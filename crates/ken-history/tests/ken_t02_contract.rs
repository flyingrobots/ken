//! Acceptance contract tests for `T02` — Resolve a complete Parley-vous scenario
//! over immutable history (`RFC 13`, `PR02`, `flyingrobots/ken#94`).
//!
//! Structured into `ken_t02_contract::golden` and `ken_t02_contract::boundary` so
//! `cargo test --test ken_t02_contract`, `cargo test ken_t02_contract::golden`, and
//! `cargo test ken_t02_contract::boundary` run the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_t02_contract {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};

    use ken_canon::domain_digest_hex;
    use ken_compiler::containment::{
        ClaimVerificationInput, CoverageSolverConfig, CutBoundSegmentStore, ProofBudget, SegmentRow,
    };
    use ken_compiler::domain::DomainBudget;
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_MANIFEST_DOMAIN, COVERAGE_WITNESS_DOMAIN,
        CanonicalValue, CompletenessKind, ContentRef, CoverageClaim, CoverageDecisionStatus,
        CoverageManifest, CoverageWitness, DEFAULT_COVERAGE_CHECK_VERSION, EstablishmentKind,
        EvidenceLimits, EvidenceSubject, ObservationKind, PopulationDomain, SegmentDescriptor,
        TypedFieldRef, WitnessCheckResult, manifest_digest_hex, witness_digest_hex,
    };
    use ken_compiler::footprint::FootprintLimits;
    use ken_compiler::operations::{
        DEFAULT_SOURCE_REHEARSAL_VERSION, MAX_SOURCE_ROLES_ENTRIES, OperationAdmissionOutcome,
        OperationAdmissionRequest, OperationAdmissionToken, OperationError,
        OperationEvidenceBundle, OperationFootprintVariant, SourceHistoryInventory,
        SourceHistoryRole, SourceRehearsalSpec, SourceRetractionTarget, SourceRoleCoverageState,
        SourceRoleEntry, admit_operation,
    };
    use ken_compiler::trust::{
        AuthorityScope, FreshnessPolicy, KEN_HMAC_SHA256_ALG, KeyStatus, OfflineTrustVerifier,
        PinnedCatalogPair, ScopeBinding, TRUST_SNAPSHOT_DOMAIN, TrustSnapshot, TrustedAuthority,
        TrustedKey, UtcTimestamp, WitnessProof, trust_snapshot_digest_hex,
    };
    use ken_compiler::{
        AudienceGrant, CheckedAuthorization, DEFAULT_EXECUTION_PROFILE, DiagnosticDisclosurePolicy,
        FieldMeta, Layer, MeasureLaw, RelationMeta, SemanticType, parse_sql_to_ir,
    };
    use ken_history::{
        Assertion, AssertionId, AssertionKind, AssertionOverlay, AssertionOverlayTarget,
        AuthoritativeInventory, BranchFactTrace, CaptureInput, CoverageError, CutFileSource,
        CutManifest, OverlayBinding, PARLEY_PROVIDER_KIND, ResolutionDisposition, ResolveError,
        ScanError, ScenarioCancelled, ScenarioRefusalReason, ScenarioResolutionBudget,
        ScenarioResolutionRequest, build_source_history_inventory_from_assertions,
        build_source_history_inventory_from_cut, capture_manifest,
        compute_assertion_overlay_digest, compute_inventory_scope_digest, parse_assertion,
        pin_authoritative_inventory, resolve_parley_scenario, resolve_parley_scenario_cancellable,
        resolve_verified_cut, scan_verified_cut, scan_verified_cut_with_limit,
        verify_and_scan_cut_with_limit_cancellable,
    };
    use parley_vous_core::digest::sha256_hex;
    use parley_vous_core::memory::MemoryFilesystem;
    use parley_vous_core::port::{
        Access, ByteWindow, Filesystem, FsError, IfAbsent, Metadata, UnixNanos,
    };
    use parley_vous_core::read::CHUNK_BYTES;
    use serde::Deserialize;
    use serde_json::{Value, json};

    const FIXTURE_JSON: &str =
        include_str!("../../../fixtures/replay/pr02_scenario_resolution.json");

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureFile {
        logical_name: String,
        source: CutFileSource,
        lines: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureTarget {
        fact_id: String,
        run: String,
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureId {
        run: String,
        seq: u64,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureScenario {
        id: String,
        targets: Vec<FixtureTarget>,
        expected_fact: String,
        expected_disposition: String,
        expected_winner: Option<FixtureId>,
        expected_value: Option<i64>,
        expected_native_retracted: Vec<FixtureId>,
        expected_hypothetical_retracted: Vec<FixtureId>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Pr02Fixture {
        provider: String,
        namespace: String,
        relation: String,
        authority_id: String,
        authorization_scope: String,
        files: Vec<FixtureFile>,
        scenarios: Vec<FixtureScenario>,
    }

    struct MountedFixture {
        fixture: Pr02Fixture,
        fs: MemoryFilesystem,
        root: String,
        inventory: AuthoritativeInventory,
        manifest: CutManifest,
        cut_id: String,
        scope_digest: String,
        source_digests: BTreeMap<String, (Vec<u8>, String)>,
    }

    struct ReferenceFactOutcome {
        disposition: ResolutionDisposition,
        winner: Option<AssertionId>,
        payload: Option<Value>,
        considered: Vec<AssertionId>,
        native_retracted: Vec<AssertionId>,
        hypothetical_retracted: Vec<AssertionId>,
    }

    struct F08TrustHarness {
        snap: TrustSnapshot,
        trust_digest: String,
        verifier: OfflineTrustVerifier,
        subject: EvidenceSubject,
        cov_manifest: CoverageManifest,
        claim_inputs: BTreeMap<String, ClaimVerificationInput>,
        store: CutBoundSegmentStore,
        audience: String,
        base_cat: String,
        comp_cat: String,
    }

    fn load_fixture() -> Pr02Fixture {
        serde_json::from_str(FIXTURE_JSON).expect("parse PR02 fixture JSON")
    }

    fn snapshot_source_files(
        fs: &MemoryFilesystem,
        root: &str,
        logical_names: &[String],
    ) -> BTreeMap<String, (Vec<u8>, String)> {
        let mut out = BTreeMap::new();
        for name in logical_names {
            let path = format!("{root}/{name}");
            let meta = fs.metadata(&path).expect("stat source file");
            let len = u32::try_from(meta.byte_len()).expect("len fits u32");
            let bytes = fs
                .read_at(&path, ByteWindow::new(0, len))
                .expect("read source file bytes");
            let digest = sha256_hex(&bytes);
            out.insert(name.clone(), (bytes, digest));
        }
        out
    }

    fn mount_pr02_fixture(root: &str) -> MountedFixture {
        let fixture = load_fixture();
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut inputs = Vec::new();
        let mut names = Vec::new();

        for file in &fixture.files {
            let path = format!("{root}/{}", file.logical_name);
            if let Some((parent, _)) = path.rsplit_once('/')
                && !parent.is_empty()
            {
                fs.create_dir_all(parent, Access::Default)
                    .expect("create parent dir");
            }
            let mut bytes = Vec::new();
            for line in &file.lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.push(b'\n');
            }
            fs.create_new(&path, &bytes, Access::Default)
                .expect("create fixture file");
            inputs.push(CaptureInput {
                logical_name: file.logical_name.clone(),
                path,
                source: file.source,
            });
            names.push(file.logical_name.clone());
        }

        let inventory =
            pin_authoritative_inventory(&fs, &fixture.namespace, &fixture.authority_id, &inputs)
                .expect("pin authoritative inventory");
        let manifest = capture_manifest(&fs, &fixture.namespace, &inputs).expect("capture cut");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("scan cut");
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, &fixture.authorization_scope)
                .expect("compute inventory scope digest");
        let source_digests = snapshot_source_files(&fs, root, &names);

        MountedFixture {
            fixture,
            fs,
            root: root.to_owned(),
            inventory,
            manifest,
            cut_id: scanned.cut_id,
            scope_digest,
            source_digests,
        }
    }

    fn build_overlay(
        mounted: &MountedFixture,
        scenario_id: &str,
        targets: Vec<AssertionOverlayTarget>,
    ) -> AssertionOverlay {
        AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: mounted.cut_id.clone(),
                provider: mounted.fixture.provider.clone(),
                namespace: mounted.fixture.namespace.clone(),
                relation: mounted.fixture.relation.clone(),
                scope_digest: mounted.scope_digest.clone(),
            },
            targets,
        )
        .expect("construct valid overlay")
    }

    fn default_request<'a>(
        mounted: &'a MountedFixture,
        overlay: &'a AssertionOverlay,
        disclosure_policy: DiagnosticDisclosurePolicy,
    ) -> ScenarioResolutionRequest<'a> {
        ScenarioResolutionRequest {
            inventory: &mounted.inventory,
            manifest: &mounted.manifest,
            overlay,
            relation: &mounted.fixture.relation,
            authorization_scope: &mounted.fixture.authorization_scope,
            source_history: None,
            admission_token: None,
            disclosure_policy,
            budget: ScenarioResolutionBudget::DEFAULT,
        }
    }

    fn parse_disposition(s: &str) -> ResolutionDisposition {
        match s {
            "asserted" => ResolutionDisposition::Asserted,
            "tombstoned" => ResolutionDisposition::Tombstoned,
            "empty" => ResolutionDisposition::Empty,
            other => panic!("unexpected fixture disposition {other}"),
        }
    }

    /// Independent reference model over raw Bronze assertions + hypothetical target set.
    fn reference_resolve_model(
        assertions: &[Assertion],
        hypothetical_targets: &BTreeSet<AssertionId>,
    ) -> BTreeMap<String, ReferenceFactOutcome> {
        let mut by_id: BTreeMap<AssertionId, &Assertion> = BTreeMap::new();
        for a in assertions {
            by_id.insert(a.id.clone(), a);
        }

        let mut native_retracted = BTreeSet::new();
        for a in by_id.values() {
            if let AssertionKind::Retract { target } = &a.kind {
                native_retracted.insert(target.clone());
            }
        }

        let mut facts: BTreeMap<String, Vec<&Assertion>> = BTreeMap::new();
        for a in by_id.values() {
            let entry = facts.entry(a.fact_id.clone()).or_default();
            if !matches!(a.kind, AssertionKind::Retract { .. }) {
                entry.push(a);
            }
        }

        let mut result = BTreeMap::new();
        for (fact_id, group) in facts {
            let mut eligible: Vec<&Assertion> = Vec::new();
            let mut nat_ex: Vec<AssertionId> = Vec::new();
            let mut hyp_ex: Vec<AssertionId> = Vec::new();

            for a in group {
                let is_nat = native_retracted.contains(&a.id);
                let is_hyp = hypothetical_targets.contains(&a.id);
                if is_nat {
                    nat_ex.push(a.id.clone());
                }
                if is_hyp {
                    hyp_ex.push(a.id.clone());
                }
                if !is_nat && !is_hyp {
                    eligible.push(a);
                }
            }

            nat_ex.sort();
            hyp_ex.sort();
            eligible.sort_by(|l, r| {
                (l.observed_at, l.effective_at, l.id.run.as_str(), l.id.seq).cmp(&(
                    r.observed_at,
                    r.effective_at,
                    r.id.run.as_str(),
                    r.id.seq,
                ))
            });

            let considered: Vec<AssertionId> = eligible.iter().map(|a| a.id.clone()).collect();
            let (disposition, winner, payload) = match eligible.last().copied() {
                None => (ResolutionDisposition::Empty, None, None),
                Some(w) => match &w.kind {
                    AssertionKind::Assert { payload } => (
                        ResolutionDisposition::Asserted,
                        Some(w.id.clone()),
                        Some(payload.clone()),
                    ),
                    AssertionKind::Tombstone => {
                        (ResolutionDisposition::Tombstoned, Some(w.id.clone()), None)
                    }
                    AssertionKind::Retract { .. } => (ResolutionDisposition::Empty, None, None),
                },
            };
            result.insert(
                fact_id,
                ReferenceFactOutcome {
                    disposition,
                    winner,
                    payload,
                    considered,
                    native_retracted: nat_ex,
                    hypothetical_retracted: hyp_ex,
                },
            );
        }

        result
    }

    fn assert_matches_reference(
        assertions: &[Assertion],
        hypothetical_targets: &BTreeSet<AssertionId>,
        branch_rows: &[ken_history::SilverRow],
        trace_facts: &[BranchFactTrace],
    ) {
        let expected = reference_resolve_model(assertions, hypothetical_targets);
        assert_eq!(trace_facts.len(), expected.len(), "fact count mismatch");

        let rows_by_fact: BTreeMap<&str, &ken_history::SilverRow> = branch_rows
            .iter()
            .map(|r| (r.fact_id.as_str(), r))
            .collect();

        for (actual_trace, (exp_fact_id, exp)) in trace_facts.iter().zip(expected.iter()) {
            assert_eq!(&actual_trace.fact_id, exp_fact_id);
            assert_eq!(
                actual_trace.disposition, exp.disposition,
                "fact {exp_fact_id}"
            );
            assert_eq!(actual_trace.winner, exp.winner, "fact {exp_fact_id}");
            assert_eq!(
                actual_trace.considered, exp.considered,
                "fact {exp_fact_id}"
            );
            assert_eq!(
                actual_trace.native_retracted, exp.native_retracted,
                "fact {exp_fact_id}"
            );
            assert_eq!(
                actual_trace.hypothetical_retracted, exp.hypothetical_retracted,
                "fact {exp_fact_id}"
            );
            match &exp.payload {
                Some(payload) => {
                    let row = rows_by_fact
                        .get(exp_fact_id.as_str())
                        .unwrap_or_else(|| panic!("expected active SilverRow for {exp_fact_id}"));
                    assert_eq!(&row.payload, payload, "payload mismatch for {exp_fact_id}");
                    assert_eq!(
                        Some(&row.winner),
                        exp.winner.as_ref(),
                        "row winner mismatch for {exp_fact_id}"
                    );
                }
                None => {
                    assert!(
                        !rows_by_fact.contains_key(exp_fact_id.as_str()),
                        "did not expect active SilverRow for {exp_fact_id}"
                    );
                }
            }
        }
    }

    fn exact_v1_profile_digest() -> String {
        domain_digest_hex(
            "ken.numeric-profile/v1",
            &json!({
                "profile": "bunny.exact/v1",
                "kind": "exact",
                "integer": "ken.int/v1",
                "rational": "ken.rational/v1",
                "zeroNormalized": true,
                "divisionByZero": "error",
                "avgAndEvenMedian": "rational"
            }),
        )
        .expect("compute bunny.exact/v1 profile digest")
    }

    fn unrestricted_domain() -> PopulationDomain {
        PopulationDomain {
            equalities: vec![],
            key_sets: vec![],
            intervals: vec![],
            null_constraints: vec![],
            temporal_role: None,
            unrestricted: true,
        }
    }

    fn items_typed_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "group".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("id".to_owned()),
                currency: None,
                temporal_role: None,
            },
            TypedFieldRef {
                field_id: "value".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
        ]
    }

    #[derive(Clone, Copy)]
    struct AttestedSegmentSpec<'a> {
        id: &'a str,
        layer: Layer,
        claim_kind: CompletenessKind,
        content_digest: &'a str,
    }

    fn make_attested_claim(
        subject: &EvidenceSubject,
        relation: &str,
        trust_digest: &str,
        audience: &str,
        spec: AttestedSegmentSpec<'_>,
    ) -> (String, ClaimVerificationInput) {
        let mut w = CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: spec.id.to_owned(),
            subject: subject.clone(),
            layer: spec.layer,
            relation: relation.to_owned(),
            claim_kind: spec.claim_kind,
            domain: unrestricted_domain(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![spec.content_digest.to_owned()],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Attested,
                issuer_id: "ken.trusted-attester/v1".to_owned(),
                verifier_profile_id: "ken.verifier/v1".to_owned(),
                trust_snapshot_digest: Some(trust_digest.to_owned()),
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: vec![],
            metadata: None,
        };
        let wd = witness_digest_hex(&w).expect("wd");
        w.witness_digest = Some(wd.clone());
        let att = OfflineTrustVerifier::sign_attestation(
            &w,
            trust_digest,
            audience,
            "key-t02-active",
            KEN_HMAC_SHA256_ALG,
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        )
        .expect("sign witness");
        (
            wd,
            ClaimVerificationInput {
                witness: w,
                proof: WitnessProof::Attestation(att),
            },
        )
    }

    fn build_f08_trust_snapshot(
        mounted: &MountedFixture,
        audience: &str,
    ) -> (TrustSnapshot, String, OfflineTrustVerifier) {
        let issuer_id = "ken.trusted-attester/v1";
        let verifier_id = "ken.verifier/v1";
        let key_id = "key-t02-active";
        let secret_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

        let mut verifier = OfflineTrustVerifier::new();
        let key_digest = verifier
            .register_key(key_id, KEN_HMAC_SHA256_ALG, secret_hex)
            .expect("register key");

        let mut snap = TrustSnapshot {
            format: TRUST_SNAPSHOT_DOMAIN.to_owned(),
            snapshot_id: "snap-t02".to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2026-12-31T23:59:59Z".to_owned(),
            freshness_policy: FreshnessPolicy::OfflinePinned,
            require_pinned_snapshot_digest: true,
            require_witness_expiry: true,
            authorities: vec![TrustedAuthority {
                issuer_id: issuer_id.to_owned(),
                scope: AuthorityScope {
                    allowed_authority_kinds: vec![
                        AuthorityKind::Attested,
                        AuthorityKind::Reconstructed,
                    ],
                    allowed_verifier_profiles: vec![verifier_id.to_owned()],
                    allowed_providers: vec![PARLEY_PROVIDER_KIND.to_owned()],
                    allowed_namespaces: vec![mounted.fixture.namespace.clone()],
                    allowed_audiences: vec![audience.to_owned()],
                    allowed_layers: vec![Layer::Silver, Layer::Bronze],
                    allowed_relations: vec![mounted.fixture.relation.clone()],
                    allowed_claim_kinds: vec![
                        CompletenessKind::CompleteRelation,
                        CompletenessKind::ResolutionHistory,
                    ],
                    allowed_scope_digests: Vec::new(),
                },
                pinned_keys: vec![TrustedKey {
                    key_id: key_id.to_owned(),
                    algorithm: KEN_HMAC_SHA256_ALG.to_owned(),
                    key_digest,
                    status: KeyStatus::Active,
                }],
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
                revoked: false,
            }],
            revoked_issuers: vec![],
            revoked_key_ids: vec![],
            snapshot_digest: None,
        };
        let trust_digest = trust_snapshot_digest_hex(&snap).expect("snap digest");
        snap.snapshot_digest = Some(trust_digest.clone());
        (snap, trust_digest, verifier)
    }

    fn sample_segment_rows() -> Vec<SegmentRow> {
        vec![SegmentRow {
            values: BTreeMap::from([
                ("group".to_owned(), CanonicalValue::String("g1".to_owned())),
                (
                    "value".to_owned(),
                    CanonicalValue::ExactInt(ken_canon::ExactInt::parse("15").expect("15")),
                ),
            ]),
        }]
    }

    fn build_f08_coverage_manifest(
        mounted: &MountedFixture,
        subject: &EvidenceSubject,
        trust_digest: &str,
        audience: &str,
        source_history: &SourceHistoryInventory,
    ) -> (
        CoverageManifest,
        BTreeMap<String, ClaimVerificationInput>,
        CutBoundSegmentStore,
    ) {
        let mut store = CutBoundSegmentStore::new(
            PARLEY_PROVIDER_KIND,
            &mounted.fixture.namespace,
            &mounted.cut_id,
        )
        .expect("cut store");
        let rows = sample_segment_rows();
        let (silver_digest, silver_len) = store
            .register_segment_rows("seg-silver", rows.clone())
            .expect("register silver");
        let bronze_digest = source_history
            .canonical_digest_hex()
            .expect("source history digest");
        let bronze_len = silver_len;
        store
            .register_verified_segment("seg-bronze", &bronze_digest, rows)
            .expect("register bronze");

        let (silver_wd, silver_claim) = make_attested_claim(
            subject,
            &mounted.fixture.relation,
            trust_digest,
            audience,
            AttestedSegmentSpec {
                id: "w-silver",
                layer: Layer::Silver,
                claim_kind: CompletenessKind::CompleteRelation,
                content_digest: &silver_digest,
            },
        );
        let (bronze_wd, bronze_claim) = make_attested_claim(
            subject,
            &mounted.fixture.relation,
            trust_digest,
            audience,
            AttestedSegmentSpec {
                id: "w-bronze",
                layer: Layer::Bronze,
                claim_kind: CompletenessKind::ResolutionHistory,
                content_digest: &bronze_digest,
            },
        );

        let fields = items_typed_fields();
        let make_seg = |id: &str, layer: Layer, kind: CompletenessKind, d: String, len: u64| {
            SegmentDescriptor {
                segment_id: id.to_owned(),
                layer,
                relation: mounted.fixture.relation.clone(),
                grain: vec!["group".to_owned()],
                fields: fields.clone(),
                domain: unrestricted_domain(),
                temporal_axis: None,
                completeness_kind: kind,
                content_ref: ContentRef::Local {
                    content_digest: d,
                    byte_length: len,
                },
            }
        };
        let make_claim = |cid: &str, sid: &str, wd: String| CoverageClaim {
            claim_id: cid.to_owned(),
            segment_id: sid.to_owned(),
            witness_digest: Some(wd),
            establishment_kind: EstablishmentKind::Attested,
        };
        let mut cov_manifest = CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: subject.clone(),
            segments: vec![
                make_seg(
                    "seg-bronze",
                    Layer::Bronze,
                    CompletenessKind::ResolutionHistory,
                    bronze_digest,
                    bronze_len,
                ),
                make_seg(
                    "seg-silver",
                    Layer::Silver,
                    CompletenessKind::CompleteRelation,
                    silver_digest,
                    silver_len,
                ),
            ],
            coverage_claims: vec![
                make_claim("claim:bronze", "seg-bronze", bronze_wd),
                make_claim("claim:silver", "seg-silver", silver_wd),
            ],
            issuer_id: "ken.trusted-attester/v1".to_owned(),
            verifier_profile_id: "ken.verifier/v1".to_owned(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        };
        cov_manifest.manifest_digest = Some(manifest_digest_hex(&cov_manifest).expect("md"));
        let claims = BTreeMap::from([
            ("claim:bronze".to_owned(), bronze_claim),
            ("claim:silver".to_owned(), silver_claim),
        ]);
        (cov_manifest, claims, store)
    }

    fn build_f08_trust_harness(
        mounted: &MountedFixture,
        source_history: &SourceHistoryInventory,
    ) -> F08TrustHarness {
        let base_cat = "3".repeat(64);
        let comp_cat = "4".repeat(64);
        let audience = "audience:t02-test".to_owned();
        let (snap, trust_digest, verifier) = build_f08_trust_snapshot(mounted, &audience);
        let scope_binding = ScopeBinding::new(&audience, &mounted.fixture.authorization_scope)
            .expect("scope binding");
        let subject = EvidenceSubject {
            provider_kind: PARLEY_PROVIDER_KIND.to_owned(),
            namespace: mounted.fixture.namespace.clone(),
            native_cut_digest: mounted.cut_id.clone(),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: base_cat.clone(),
            evidence_catalog_digest: Some(comp_cat.clone()),
            numeric_profile_id: "bunny.exact/v1".to_owned(),
            numeric_profile_digest: exact_v1_profile_digest(),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: scope_binding.scope_digest().to_owned(),
        };
        let (cov_manifest, claim_inputs, store) = build_f08_coverage_manifest(
            mounted,
            &subject,
            &trust_digest,
            &audience,
            source_history,
        );

        F08TrustHarness {
            snap,
            trust_digest,
            verifier,
            subject,
            cov_manifest,
            claim_inputs,
            store,
            audience,
            base_cat,
            comp_cat,
        }
    }

    fn items_catalog(relation: &str) -> BTreeMap<String, RelationMeta> {
        BTreeMap::from([(
            relation.to_owned(),
            RelationMeta {
                name: relation.to_owned(),
                grain: vec!["group".to_owned()],
                fields: BTreeMap::from([
                    (
                        "group".to_owned(),
                        FieldMeta {
                            field_id: "group".to_owned(),
                            quantity_kind: "dimension".to_owned(),
                            unit: "id".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: MeasureLaw::NonAdditive,
                            additive_across: BTreeSet::new(),
                        },
                    ),
                    (
                        "value".to_owned(),
                        FieldMeta {
                            field_id: "value".to_owned(),
                            quantity_kind: "count".to_owned(),
                            unit: "count".to_owned(),
                            currency: None,
                            temporal_role: None,
                            law: MeasureLaw::Sum,
                            additive_across: BTreeSet::from(["group".to_owned()]),
                        },
                    ),
                ]),
            },
        )])
    }

    fn admit_single_op(
        harness: &F08TrustHarness,
        mounted: &MountedFixture,
        variant: &OperationFootprintVariant,
        source_history: Option<&SourceHistoryInventory>,
    ) -> OperationAdmissionToken {
        let catalog = items_catalog(&mounted.fixture.relation);
        let catalog_pair =
            PinnedCatalogPair::new(harness.base_cat.clone(), harness.comp_cat.clone())
                .expect("catalog pair");
        let ir = parse_sql_to_ir("SELECT group, SUM(value) AS total FROM items GROUP BY group")
            .expect("parse SQL");
        let field_types = BTreeMap::new();
        let disjoint = BTreeSet::new();
        let auth = CheckedAuthorization {
            audience: harness.audience.clone(),
            grant: AudienceGrant::Entitled,
            population_scope: mounted.fixture.authorization_scope.clone(),
            authorized_relations: BTreeSet::from([mounted.fixture.relation.clone()]),
            permitted_observations: BTreeSet::from([
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
                ObservationKind::ResolutionHistory,
            ]),
            disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
        };
        let config = CoverageSolverConfig {
            admission_policy_digest: "6".repeat(64),
            trust_profile_digest: harness.trust_digest.clone(),
            proof_budget: ProofBudget::DEFAULT,
            evidence_limits: EvidenceLimits::DEFAULT,
        };
        let eval_time = UtcTimestamp::parse("2026-06-15T12:00:00Z").expect("eval time");
        let req = OperationAdmissionRequest {
            ir: &ir,
            variant,
            catalog: &catalog,
            catalog_pair: &catalog_pair,
            field_types: &field_types,
            evidence: OperationEvidenceBundle::SingleSubject {
                manifest: &harness.cov_manifest,
                claim_inputs: &harness.claim_inputs,
                content_adapter: &harness.store,
                source_history,
            },
            trust_snapshot: &harness.snap,
            authorization: &auth,
            evaluation_time: eval_time,
            live_revocation_verified: false,
            disjointness_evidence: &[],
            required_disjointness_fields: &disjoint,
            footprint_limits: FootprintLimits::DEFAULT,
            domain_budget: DomainBudget::DEFAULT,
            solver_config: &config,
        };
        match admit_operation(&req, &harness.verifier) {
            OperationAdmissionOutcome::Admitted(tok) => *tok,
            other => panic!("expected admitted token, got {other:?}"),
        }
    }

    fn mint_f08_tokens(
        mounted: &MountedFixture,
        source_history: &SourceHistoryInventory,
        scenario_id: &str,
        targets: Vec<AssertionOverlayTarget>,
    ) -> (
        AssertionOverlay,
        OperationAdmissionToken,
        OperationAdmissionToken,
    ) {
        let harness = build_f08_trust_harness(mounted, source_history);
        let overlay = AssertionOverlay::new(
            scenario_id,
            OverlayBinding {
                base_cut_digest: mounted.cut_id.clone(),
                provider: mounted.fixture.provider.clone(),
                namespace: mounted.fixture.namespace.clone(),
                relation: mounted.fixture.relation.clone(),
                scope_digest: harness.subject.scope_digest.clone(),
            },
            targets,
        )
        .expect("construct F08-bound overlay");

        let value_variant = OperationFootprintVariant::ValueQuery {
            subject: harness.subject.clone(),
            requested_observations: vec![ObservationKind::Values],
        };
        let value_tok = admit_single_op(&harness, mounted, &value_variant, None);

        let overlay_digest = compute_assertion_overlay_digest(&overlay).expect("overlay digest");
        let rehearsal_variant = OperationFootprintVariant::SourceRehearsal {
            spec: SourceRehearsalSpec {
                baseline_subject: harness.subject.clone(),
                scenario_id: overlay.scenario_id().to_owned(),
                scenario_digest: overlay_digest,
                explanation_version: DEFAULT_SOURCE_REHEARSAL_VERSION.to_owned(),
                targets: overlay
                    .targets()
                    .iter()
                    .map(|t| SourceRetractionTarget {
                        fact_id: t.fact_id().to_owned(),
                        run: t.run().to_owned(),
                        seq: t.seq(),
                    })
                    .collect(),
                competing_fact_ids: vec!["r2".to_owned()],
            },
        };
        let rehearsal_tok =
            admit_single_op(&harness, mounted, &rehearsal_variant, Some(source_history));

        (overlay, value_tok, rehearsal_tok)
    }

    fn verify_single_fixture_scenario(
        mounted: &MountedFixture,
        all_assertions: &[Assertion],
        baseline_direct: &ken_history::ResolvedCut,
        source_history: &SourceHistoryInventory,
        scenario: &FixtureScenario,
    ) {
        let targets: Vec<AssertionOverlayTarget> = scenario
            .targets
            .iter()
            .map(|t| {
                AssertionOverlayTarget::new(&t.fact_id, &t.run, t.seq)
                    .expect("valid fixture target")
            })
            .collect();
        let overlay = build_overlay(mounted, &scenario.id, targets);
        let overlay_digest = compute_assertion_overlay_digest(&overlay).expect("overlay digest");

        let mut req = default_request(mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        req.source_history = Some(source_history);

        let outcome = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        assert_eq!(
            outcome.status(),
            CoverageDecisionStatus::Established,
            "scenario {} should resolve, got {outcome:?}",
            scenario.id
        );
        let resolved = outcome.as_resolved().expect("resolved scenario");

        assert!(resolved.is_counterfactual);
        assert_eq!(resolved.scenario_id, scenario.id);
        assert_eq!(resolved.overlay_digest, overlay_digest);
        assert_eq!(resolved.base_cut_id, mounted.cut_id);
        assert_eq!(resolved.trace.base_cut_id, mounted.cut_id);
        assert_eq!(resolved.baseline_rows, baseline_direct.rows);
        assert_eq!(resolved.baseline_evidence, baseline_direct.evidence);

        let target_ids: BTreeSet<AssertionId> = scenario
            .targets
            .iter()
            .map(|t| AssertionId::new(&t.run, t.seq))
            .collect();
        assert_matches_reference(
            all_assertions,
            &target_ids,
            &resolved.branch_rows,
            &resolved.trace.facts,
        );

        let fact_trace = resolved
            .trace
            .fact(&scenario.expected_fact)
            .unwrap_or_else(|| panic!("missing trace for {}", scenario.expected_fact));
        assert_eq!(
            fact_trace.disposition,
            parse_disposition(&scenario.expected_disposition),
            "scenario {}",
            scenario.id
        );
        let exp_winner = scenario
            .expected_winner
            .as_ref()
            .map(|w| AssertionId::new(&w.run, w.seq));
        assert_eq!(fact_trace.winner, exp_winner, "scenario {}", scenario.id);

        let exp_nat: Vec<AssertionId> = scenario
            .expected_native_retracted
            .iter()
            .map(|id| AssertionId::new(&id.run, id.seq))
            .collect();
        let exp_hyp: Vec<AssertionId> = scenario
            .expected_hypothetical_retracted
            .iter()
            .map(|id| AssertionId::new(&id.run, id.seq))
            .collect();
        assert_eq!(fact_trace.native_retracted, exp_nat);
        assert_eq!(fact_trace.hypothetical_retracted, exp_hyp);

        match scenario.expected_value {
            Some(exp_val) => {
                let row = resolved
                    .branch_rows
                    .iter()
                    .find(|r| r.fact_id == scenario.expected_fact)
                    .unwrap_or_else(|| {
                        panic!("expected active row for {}", scenario.expected_fact)
                    });
                assert_eq!(row.payload["value"], json!(exp_val));
            }
            None => {
                assert!(
                    !resolved
                        .branch_rows
                        .iter()
                        .any(|r| r.fact_id == scenario.expected_fact)
                );
            }
        }
    }

    /// Oracle: RFC 13 §2 (PR02) + Issue #94 `ken_t02_contract::golden` + independent reference model.
    #[test]
    fn golden() {
        let mounted = mount_pr02_fixture("/pr02-cut");
        let scanned = scan_verified_cut(&mounted.fs, &mounted.root, &mounted.manifest)
            .expect("scan complete fixture");
        let all_assertions: Vec<Assertion> = scanned
            .records
            .iter()
            .map(|r| parse_assertion(r).expect("parse assertion"))
            .collect();
        let baseline_direct = resolve_verified_cut(&mounted.fs, &mounted.root, &mounted.manifest)
            .expect("baseline resolve_verified_cut");
        let source_history = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("extract source history inventory");
        assert!(source_history.contains_complete_assertion("f_tomb", "run-a", 12));
        assert!(!source_history.contains_complete_assertion("f_retracted_pred", "run-a", 21));

        let r1_base = baseline_direct
            .rows
            .iter()
            .find(|r| r.fact_id == "r1")
            .expect("baseline r1");
        assert_eq!(r1_base.winner, AssertionId::new("run-a", 2));
        assert_eq!(r1_base.payload["value"], json!(15));
        let tomb_base = baseline_direct
            .evidence
            .iter()
            .find(|e| e.fact_id == "f_tomb")
            .expect("baseline f_tomb");
        assert_eq!(tomb_base.disposition, ResolutionDisposition::Tombstoned);
        assert_eq!(tomb_base.winner, Some(AssertionId::new("run-a", 12)));

        assert!(mounted.fixture.scenarios.len() >= 6);
        for scenario in &mounted.fixture.scenarios {
            verify_single_fixture_scenario(
                &mounted,
                &all_assertions,
                &baseline_direct,
                &source_history,
                scenario,
            );
        }

        // Verify F08 admitted SourceRehearsal token succeeds end-to-end.
        let (r1_overlay, _value_tok, rehearsal_tok) = mint_f08_tokens(
            &mounted,
            &source_history,
            "admitted-retract-15",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );
        let mut admitted_req = default_request(
            &mounted,
            &r1_overlay,
            DiagnosticDisclosurePolicy::FullInternal,
        );
        admitted_req.source_history = Some(&source_history);
        admitted_req.admission_token = Some(&rehearsal_tok);
        let admitted_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &admitted_req);
        assert_eq!(admitted_out.status(), CoverageDecisionStatus::Established);
        let admitted_r1 = admitted_out
            .as_resolved()
            .expect("resolved with F08 token")
            .branch_rows
            .iter()
            .find(|r| r.fact_id == "r1")
            .expect("r1 row");
        assert_eq!(admitted_r1.winner, AssertionId::new("run-a", 1));
        assert_eq!(admitted_r1.payload["value"], json!(10));

        // Verify source bytes and SHA-256 digests stay strictly identical before and after.
        let names: Vec<String> = mounted
            .fixture
            .files
            .iter()
            .map(|f| f.logical_name.clone())
            .collect();
        let after_digests = snapshot_source_files(&mounted.fs, &mounted.root, &names);
        assert_eq!(
            after_digests, mounted.source_digests,
            "source bytes and SHA-256 digests must remain strictly identical"
        );
    }

    fn assert_retracted_predecessors_stay_ineligible(mounted: &MountedFixture) {
        let skip_overlay = build_overlay(
            mounted,
            "skip-natively-retracted",
            vec![AssertionOverlayTarget::new("f_retracted_pred", "run-a", 23).expect("t23")],
        );
        let skip_res = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &skip_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        )
        .as_resolved()
        .expect("resolved")
        .clone();
        let skip_trace = skip_res
            .trace
            .fact("f_retracted_pred")
            .expect("f_retracted_pred trace");
        assert_eq!(skip_trace.disposition, ResolutionDisposition::Asserted);
        assert_eq!(skip_trace.winner, Some(AssertionId::new("run-a", 20)));
        assert_eq!(
            skip_trace.native_retracted,
            vec![AssertionId::new("run-a", 21)]
        );
        assert_eq!(
            skip_trace.hypothetical_retracted,
            vec![AssertionId::new("run-a", 23)]
        );
        assert!(
            !skip_trace
                .considered
                .contains(&AssertionId::new("run-a", 21))
        );

        let empty_overlay = build_overlay(
            mounted,
            "empty-when-only-predecessor-natively-retracted",
            vec![AssertionOverlayTarget::new("f_only_retracted_pred", "run-a", 32).expect("t32")],
        );
        let empty_res = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &empty_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        )
        .as_resolved()
        .expect("resolved empty")
        .clone();
        let empty_trace = empty_res
            .trace
            .fact("f_only_retracted_pred")
            .expect("trace");
        assert_eq!(empty_trace.disposition, ResolutionDisposition::Empty);
        assert_eq!(empty_trace.winner, None);
        assert_eq!(
            empty_trace.native_retracted,
            vec![AssertionId::new("run-a", 30)]
        );
        assert_eq!(
            empty_trace.hypothetical_retracted,
            vec![AssertionId::new("run-a", 32)]
        );
    }

    fn assert_omitted_prefix_requires_evidence(mounted: &MountedFixture) {
        let partial_manifest = capture_manifest(
            &mounted.fs,
            &mounted.fixture.namespace,
            &[CaptureInput {
                logical_name: "history/02_corrections.jsonl".to_owned(),
                path: format!("{}/history/02_corrections.jsonl", mounted.root),
                source: CutFileSource::History,
            }],
        )
        .expect("capture incomplete manifest");
        let r1_overlay = build_overlay(
            mounted,
            "incomplete-omitted-predecessor",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        );
        let mut omitted_req = default_request(
            mounted,
            &r1_overlay,
            DiagnosticDisclosurePolicy::FullInternal,
        );
        omitted_req.manifest = &partial_manifest;
        let inc_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &omitted_req);
        assert_eq!(inc_out.status(), CoverageDecisionStatus::RequiresEvidence);
        assert!(matches!(
            inc_out.reason(),
            Some(ScenarioRefusalReason::IncompletePrefix { logical_name, .. })
                if logical_name == "history/01_predecessors.jsonl"
        ));

        // Incomplete prefix paired with cross-fact target STILL yields RequiresEvidence first.
        let cross_overlay = build_overlay(
            mounted,
            "cross-fact-on-incomplete",
            vec![AssertionOverlayTarget::new("r2", "run-a", 2).expect("wrong fact")],
        );
        let mut cross_inc_req = default_request(
            mounted,
            &cross_overlay,
            DiagnosticDisclosurePolicy::RedactedGeneric,
        );
        cross_inc_req.manifest = &partial_manifest;
        let inc_before_target = resolve_parley_scenario(&mounted.fs, &mounted.root, &cross_inc_req);
        assert_eq!(
            inc_before_target.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        let redacted_diag = inc_before_target.consumer_diagnostic();
        assert!(!redacted_diag.message.contains("01_predecessors"));
        assert!(!redacted_diag.message.contains("r2"));
        assert!(!redacted_diag.message.contains("run-a"));
    }

    fn assert_truncated_and_missing_prefix_require_evidence(mounted: &MountedFixture) {
        let r1_overlay = build_overlay(
            mounted,
            "incomplete-truncated-or-missing",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        );
        let mut file2_bytes = Vec::new();
        for line in &mounted.fixture.files[1].lines {
            file2_bytes.extend_from_slice(line.as_bytes());
            file2_bytes.push(b'\n');
        }
        let mut trunc_fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        trunc_fs
            .create_dir_all("/trunc/history", Access::Default)
            .expect("mkdir");
        let first_line = format!("{}\n", mounted.fixture.files[0].lines[0]);
        trunc_fs
            .create_new(
                "/trunc/history/01_predecessors.jsonl",
                first_line.as_bytes(),
                Access::Default,
            )
            .expect("write partial 01");
        trunc_fs
            .create_new(
                "/trunc/history/02_corrections.jsonl",
                &file2_bytes,
                Access::Default,
            )
            .expect("write 02");
        let trunc_manifest = capture_manifest(
            &trunc_fs,
            &mounted.fixture.namespace,
            &[
                CaptureInput {
                    logical_name: "history/01_predecessors.jsonl".to_owned(),
                    path: "/trunc/history/01_predecessors.jsonl".to_owned(),
                    source: CutFileSource::History,
                },
                CaptureInput {
                    logical_name: "history/02_corrections.jsonl".to_owned(),
                    path: "/trunc/history/02_corrections.jsonl".to_owned(),
                    source: CutFileSource::History,
                },
            ],
        )
        .expect("capture truncated manifest");
        let mut trunc_req = default_request(
            mounted,
            &r1_overlay,
            DiagnosticDisclosurePolicy::FullInternal,
        );
        trunc_req.manifest = &trunc_manifest;
        let partial_out = resolve_parley_scenario(&trunc_fs, "/trunc", &trunc_req);
        assert_eq!(
            partial_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            partial_out.reason(),
            Some(ScenarioRefusalReason::IncompletePrefix { logical_name, .. })
                if logical_name == "history/01_predecessors.jsonl"
        ));

        let mut missing_fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        missing_fs
            .create_dir_all("/missing/history", Access::Default)
            .expect("mkdir");
        missing_fs
            .create_new(
                "/missing/history/02_corrections.jsonl",
                &file2_bytes,
                Access::Default,
            )
            .expect("write 02");
        let missing_out = resolve_parley_scenario(
            &missing_fs,
            "/missing",
            &default_request(
                mounted,
                &r1_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(
            missing_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            missing_out.reason(),
            Some(ScenarioRefusalReason::IncompletePrefix { logical_name, .. })
                if logical_name == "history/01_predecessors.jsonl"
        ));
    }

    fn assert_source_history_role_boundaries(mounted: &MountedFixture) {
        let r1_overlay = build_overlay(
            mounted,
            "source-history-role-check",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        );
        let mut hist = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build source history");

        for entry in &mut hist.entries {
            if entry.fact_id == "r1" && entry.role == SourceHistoryRole::Excluded {
                entry.state = SourceRoleCoverageState::Missing;
            }
        }
        let mut missing_req = default_request(
            mounted,
            &r1_overlay,
            DiagnosticDisclosurePolicy::FullInternal,
        );
        missing_req.source_history = Some(&hist);
        let missing_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &missing_req);
        assert_eq!(
            missing_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            missing_out.reason(),
            Some(ScenarioRefusalReason::IncompleteSourceHistory { fact_id, role, .. })
                if fact_id == "r1" && *role == SourceHistoryRole::Excluded
        ));

        for entry in &mut hist.entries {
            if entry.fact_id == "r1" && entry.role == SourceHistoryRole::Excluded {
                entry.state = SourceRoleCoverageState::Redacted;
            }
        }
        let mut redacted_req = default_request(
            mounted,
            &r1_overlay,
            DiagnosticDisclosurePolicy::RedactedGeneric,
        );
        redacted_req.source_history = Some(&hist);
        let redacted_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &redacted_req);
        assert_eq!(
            redacted_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            redacted_out.reason(),
            Some(ScenarioRefusalReason::RedactedSourceHistory { fact_id, role, .. })
                if fact_id == "r1" && *role == SourceHistoryRole::Excluded
        ));
        assert!(!redacted_out.consumer_diagnostic().message.contains("r1"));
    }

    fn assert_cross_fact_target_rejections(mounted: &MountedFixture) {
        let cross_overlay = build_overlay(
            mounted,
            "cross-fact-complete",
            vec![AssertionOverlayTarget::new("r2", "run-a", 2).expect("wrong fact")],
        );
        let cross_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &cross_overlay,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            ),
        );
        assert_eq!(cross_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            cross_out.reason(),
            Some(ScenarioRefusalReason::CrossFactTarget {
                target_fact_id,
                actual_fact_id,
                assertion_id,
            }) if target_fact_id == "r2"
                && actual_fact_id == "r1"
                && *assertion_id == AssertionId::new("run-a", 2)
        ));
        let cross_diag = cross_out.consumer_diagnostic();
        assert!(!cross_diag.message.contains("r1"));
        assert!(!cross_diag.message.contains("r2"));
        assert!(!cross_diag.message.contains("run-a"));

        let mixed_overlay = build_overlay(
            mounted,
            "mixed-valid-and-cross-fact",
            vec![
                AssertionOverlayTarget::new("r1", "run-a", 2).expect("valid"),
                AssertionOverlayTarget::new("r2", "run-a", 12).expect("cross-fact"),
            ],
        );
        let mixed_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &mixed_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(mixed_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            mixed_out.reason(),
            Some(ScenarioRefusalReason::CrossFactTarget {
                target_fact_id,
                actual_fact_id,
                ..
            }) if target_fact_id == "r2" && actual_fact_id == "f_tomb"
        ));
    }

    fn assert_rfc13_invalid_target_rejections(mounted: &MountedFixture) {
        let missing_target_overlay = build_overlay(
            mounted,
            "nonexistent-target",
            vec![AssertionOverlayTarget::new("r1", "run-a", 999).expect("t999")],
        );
        let nonexistent_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &missing_target_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(nonexistent_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            nonexistent_out.reason(),
            Some(ScenarioRefusalReason::NonexistentTarget { assertion_id, .. })
                if *assertion_id == AssertionId::new("run-a", 999)
        ));

        let retract_of_retract = build_overlay(
            mounted,
            "retract-native-retract",
            vec![AssertionOverlayTarget::new("f_retracted_pred", "run-a", 22).expect("t22")],
        );
        let ror_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &retract_of_retract,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(ror_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            ror_out.reason(),
            Some(ScenarioRefusalReason::RetractionOfRetraction { assertion_id, .. })
                if *assertion_id == AssertionId::new("run-a", 22)
        ));

        let already_retracted = build_overlay(
            mounted,
            "already-natively-retracted",
            vec![AssertionOverlayTarget::new("f_retracted_pred", "run-a", 21).expect("t21")],
        );
        let already_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &already_retracted,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(already_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            already_out.reason(),
            Some(ScenarioRefusalReason::TargetAlreadyRetracted { assertion_id, .. })
                if *assertion_id == AssertionId::new("run-a", 21)
        ));
    }

    fn assert_binding_rejections(mounted: &MountedFixture) {
        let wrong_cut_overlay = AssertionOverlay::new(
            "wrong-cut",
            OverlayBinding {
                base_cut_digest: "0".repeat(64),
                provider: mounted.fixture.provider.clone(),
                namespace: mounted.fixture.namespace.clone(),
                relation: mounted.fixture.relation.clone(),
                scope_digest: mounted.scope_digest.clone(),
            },
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        )
        .expect("wrong cut overlay");
        let wrong_cut_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &wrong_cut_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(wrong_cut_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            wrong_cut_out.reason(),
            Some(ScenarioRefusalReason::CutDigestMismatch { .. })
        ));

        let wrong_scope_overlay = AssertionOverlay::new(
            "wrong-scope",
            OverlayBinding {
                base_cut_digest: mounted.cut_id.clone(),
                provider: mounted.fixture.provider.clone(),
                namespace: mounted.fixture.namespace.clone(),
                relation: mounted.fixture.relation.clone(),
                scope_digest: "f".repeat(64),
            },
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        )
        .expect("wrong scope overlay");
        let wrong_scope_out = resolve_parley_scenario(
            &mounted.fs,
            &mounted.root,
            &default_request(
                mounted,
                &wrong_scope_overlay,
                DiagnosticDisclosurePolicy::FullInternal,
            ),
        );
        assert_eq!(wrong_scope_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            wrong_scope_out.reason(),
            Some(ScenarioRefusalReason::ScopeBindingMismatch { field, .. })
                if *field == "scopeDigest"
        ));
    }

    fn assert_token_and_budget_rejections(mounted: &MountedFixture) {
        let full_hist = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("full source history");
        let (f08_overlay, value_tok, _rehearsal_tok) = mint_f08_tokens(
            mounted,
            &full_hist,
            "value-token-rejected",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        );
        let mut value_tok_req = default_request(
            mounted,
            &f08_overlay,
            DiagnosticDisclosurePolicy::FullInternal,
        );
        value_tok_req.source_history = Some(&full_hist);
        value_tok_req.admission_token = Some(&value_tok);
        let value_tok_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &value_tok_req);
        assert_eq!(value_tok_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            value_tok_out.reason(),
            Some(ScenarioRefusalReason::OperationTokenRejected { .. })
        ));

        let r1_overlay = build_overlay(
            mounted,
            "budget-check",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("t2")],
        );
        let mut budget_req = default_request(
            mounted,
            &r1_overlay,
            DiagnosticDisclosurePolicy::FullInternal,
        );
        budget_req.budget = ScenarioResolutionBudget {
            max_targets: 1,
            max_assertions: 2,
            max_facts: 100,
        };
        let budget_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &budget_req);
        assert_eq!(budget_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            budget_out.reason(),
            Some(ScenarioRefusalReason::BudgetExceeded { limit, .. })
                if *limit == "maxAssertions"
        ));
    }

    fn run_single_shuffle_seed(
        base_lines: &[&str],
        seed: u64,
    ) -> (Vec<ken_history::SilverRow>, Vec<BranchFactTrace>) {
        let mut shuffled = base_lines.to_vec();
        let mut state = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        for i in (1..shuffled.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let j = usize::try_from((state >> 33) % u64::try_from(i + 1).unwrap()).unwrap();
            shuffled.swap(i, j);
        }

        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        fs.create_dir_all("/stress/h", Access::Default)
            .expect("mkdir");
        let mut body = Vec::new();
        for line in &shuffled {
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
        }
        fs.create_new("/stress/h/events.jsonl", &body, Access::Default)
            .expect("write");

        let inputs = vec![CaptureInput {
            logical_name: "h/events.jsonl".to_owned(),
            path: "/stress/h/events.jsonl".to_owned(),
            source: CutFileSource::History,
        }];
        let inventory =
            pin_authoritative_inventory(&fs, "stress", "auth/v1", &inputs).expect("pin stress inv");
        let manifest = capture_manifest(&fs, "stress", &inputs).expect("capture");
        let scanned = scan_verified_cut(&fs, "/stress", &manifest).expect("scan");
        let assertions: Vec<Assertion> = scanned
            .records
            .iter()
            .map(|r| parse_assertion(r).expect("parse"))
            .collect();
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:stress").expect("scope");

        let targets = vec![
            AssertionOverlayTarget::new("tie", "run-a", 4).expect("t1"),
            AssertionOverlayTarget::new("tie", "run-a", 3).expect("t2"),
            AssertionOverlayTarget::new("all_gone", "run-c", 3).expect("t3"),
            AssertionOverlayTarget::new("tomb_mix", "run-d", 4).expect("t4"),
        ];
        let overlay = AssertionOverlay::new(
            "stress-scenario",
            OverlayBinding {
                base_cut_digest: scanned.cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "stress".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            targets,
        )
        .expect("stress overlay");

        let out = resolve_parley_scenario(
            &fs,
            "/stress",
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:stress",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        let res = out
            .as_resolved()
            .unwrap_or_else(|| panic!("seed {seed}: expected resolved, got {out:?}"));

        let hyp_set = BTreeSet::from([
            AssertionId::new("run-a", 4),
            AssertionId::new("run-a", 3),
            AssertionId::new("run-c", 3),
            AssertionId::new("run-d", 4),
        ]);
        assert_matches_reference(&assertions, &hyp_set, &res.branch_rows, &res.trace.facts);

        assert_eq!(
            res.trace.fact("tie").expect("tie").winner,
            Some(AssertionId::new("run-b", 1)),
            "seed {seed}: tie winner should be (run-b, 1) over (run-a, 2)"
        );
        assert_eq!(
            res.trace.fact("all_gone").expect("all_gone").disposition,
            ResolutionDisposition::Empty
        );
        assert_eq!(
            res.trace.fact("tomb_mix").expect("tomb_mix").winner,
            Some(AssertionId::new("run-d", 1)),
            "seed {seed}: tomb_mix must skip natively retracted (run-d, 2) and restore (run-d, 1)"
        );

        (res.branch_rows.clone(), res.trace.facts.clone())
    }

    fn run_shuffled_record_stress_oracle() {
        let base_lines = [
            r#"{"run":"run-a","seq":1,"fact_id":"tie","kind":"assert","effective_at":10,"observed_at":50,"payload":{"v":"a1"}}"#,
            r#"{"run":"run-a","seq":2,"fact_id":"tie","kind":"assert","effective_at":10,"observed_at":50,"payload":{"v":"a2"}}"#,
            r#"{"run":"run-b","seq":1,"fact_id":"tie","kind":"assert","effective_at":10,"observed_at":50,"payload":{"v":"b1"}}"#,
            r#"{"run":"run-a","seq":3,"fact_id":"tie","kind":"assert","effective_at":20,"observed_at":50,"payload":{"v":"eff20"}}"#,
            r#"{"run":"run-a","seq":4,"fact_id":"tie","kind":"assert","effective_at":5,"observed_at":60,"payload":{"v":"obs60"}}"#,
            r#"{"run":"run-c","seq":1,"fact_id":"all_gone","kind":"assert","effective_at":1,"observed_at":10,"payload":{"v":1}}"#,
            r#"{"run":"run-c","seq":2,"fact_id":"all_gone","kind":"retract","effective_at":1,"observed_at":15,"target":{"run":"run-c","seq":1}}"#,
            r#"{"run":"run-c","seq":3,"fact_id":"all_gone","kind":"assert","effective_at":1,"observed_at":20,"payload":{"v":2}}"#,
            r#"{"run":"run-d","seq":1,"fact_id":"tomb_mix","kind":"assert","effective_at":1,"observed_at":10,"payload":{"v":100}}"#,
            r#"{"run":"run-d","seq":2,"fact_id":"tomb_mix","kind":"assert","effective_at":1,"observed_at":20,"payload":{"v":200}}"#,
            r#"{"run":"run-d","seq":3,"fact_id":"tomb_mix","kind":"retract","effective_at":1,"observed_at":25,"target":{"run":"run-d","seq":2}}"#,
            r#"{"run":"run-d","seq":4,"fact_id":"tomb_mix","kind":"tombstone","effective_at":1,"observed_at":30}"#,
            r#"{"run":"run-z","seq":1,"fact_id":"steady","kind":"assert","effective_at":1,"observed_at":10,"payload":{"v":999}}"#,
        ];

        let mut canonical_resolved = None;
        for seed in 0u64..32 {
            let current = run_single_shuffle_seed(&base_lines, seed);
            match &canonical_resolved {
                None => canonical_resolved = Some(current),
                Some(expected) => {
                    assert_eq!(&current, expected, "seed {seed}: shuffled output diverged");
                }
            }
        }
    }

    /// Oracle: RFC 13 §2.1–§2.5 + Issue #94 `ken_t02_contract::boundary` + shuffled stress oracle.
    #[test]
    fn boundary() {
        let mounted = mount_pr02_fixture("/pr02-boundary");
        assert_retracted_predecessors_stay_ineligible(&mounted);
        assert_omitted_prefix_requires_evidence(&mounted);
        assert_truncated_and_missing_prefix_require_evidence(&mounted);
        assert_source_history_role_boundaries(&mounted);
        assert_cross_fact_target_rejections(&mounted);
        assert_rfc13_invalid_target_rejections(&mounted);
        assert_binding_rejections(&mounted);
        assert_token_and_budget_rejections(&mounted);
        run_shuffled_record_stress_oracle();
    }

    fn forged_complete_inventory_for_facts(
        relation: &str,
        cut_digest: &str,
        fact_ids: &[&str],
    ) -> SourceHistoryInventory {
        let mut entries = Vec::with_capacity(fact_ids.len() * SourceHistoryRole::ALL.len());
        for &fact_id in fact_ids {
            for role in SourceHistoryRole::ALL {
                entries.push(SourceRoleEntry {
                    fact_id: fact_id.to_owned(),
                    role,
                    state: SourceRoleCoverageState::Complete,
                    assertion_ids: Vec::new(),
                });
            }
        }
        SourceHistoryInventory {
            relation: relation.to_owned(),
            cut_digest: cut_digest.to_owned(),
            entries,
        }
    }

    fn mount_inline_cut(
        root: &str,
        namespace: &str,
        lines: &[&str],
    ) -> (
        MemoryFilesystem,
        AuthoritativeInventory,
        CutManifest,
        String,
    ) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let dir = format!("{root}/h");
        let path = format!("{dir}/events.jsonl");
        fs.create_dir_all(&dir, Access::Default).expect("mkdir");
        let mut body = Vec::new();
        for line in lines {
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
        }
        fs.create_new(&path, &body, Access::Default).expect("write");
        let inputs = vec![CaptureInput {
            logical_name: "h/events.jsonl".to_owned(),
            path,
            source: CutFileSource::History,
        }];
        let inventory =
            pin_authoritative_inventory(&fs, namespace, "auth/v1", &inputs).expect("pin inv");
        let manifest = capture_manifest(&fs, namespace, &inputs).expect("capture");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("scan");
        (fs, inventory, manifest, scanned.cut_id)
    }

    /// Oracle: G-7 — F08 `SourceRehearsal` admission token must not bypass `source_history_digest`
    /// when `request.source_history` is `None`.
    #[test]
    fn admission_token_rejected_when_source_history_omitted() {
        let mounted = mount_pr02_fixture("/pr02-g7-omitted");
        let source_history = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build authentic source history");
        let (overlay, _value_tok, rehearsal_tok) = mint_f08_tokens(
            &mounted,
            &source_history,
            "g7-omitted-source-history",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );
        let mut req = default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        req.source_history = None;
        req.admission_token = Some(&rehearsal_tok);

        let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::OperationTokenRejected { .. })
            ),
            "expected OperationTokenRejected when source_history is omitted with F08 token, got {out:?}"
        );
    }

    /// Oracle: G-7 — F08 `SourceRehearsal` admission token minted against a forged inventory
    /// whose digest disagrees with the verified Bronze cut must be rejected even when the
    /// forged inventory is supplied.
    #[test]
    fn admission_token_rejected_when_bound_inventory_disagrees_with_bronze_history() {
        let mounted = mount_pr02_fixture("/pr02-g7-forged-token");
        let mut forged = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build authentic source history");
        // Tamper an unrelated fact's excluded/considered role so F08 still admits targeting r1,
        // while the inventory no longer matches the scanned Bronze history.
        for entry in &mut forged.entries {
            if entry.fact_id == "f_tomb" && entry.role == SourceHistoryRole::Excluded {
                entry.assertion_ids.clear();
            }
        }
        let (overlay, _value_tok, forged_tok) = mint_f08_tokens(
            &mounted,
            &forged,
            "g7-forged-bound-history",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );
        let mut req = default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        req.source_history = Some(&forged);
        req.admission_token = Some(&forged_tok);

        let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::OperationTokenRejected { .. })
            ),
            "expected OperationTokenRejected when token source_history_digest disagrees with Bronze cut, got {out:?}"
        );
    }

    /// Oracle: G-8(a) — Partial `SourceHistoryInventory` omitting scoped facts from Bronze
    /// history must yield `RequiresEvidence(IncompleteSourceHistory)` instead of resolving.
    #[test]
    fn partial_source_history_omitting_scoped_facts_requires_evidence() {
        let mounted = mount_pr02_fixture("/pr02-g8-partial");
        let partial = forged_complete_inventory_for_facts(
            &mounted.fixture.relation,
            &mounted.cut_id,
            &["r1"],
        );
        let overlay = build_overlay(
            &mounted,
            "g8-partial-inv",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );
        let mut req = default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        req.source_history = Some(&partial);

        let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        assert_eq!(out.status(), CoverageDecisionStatus::RequiresEvidence);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::IncompleteSourceHistory { fact_id, .. })
                    if fact_id != "r1"
            ),
            "expected RequiresEvidence(IncompleteSourceHistory) for omitted scoped fact, got {out:?}"
        );
    }

    /// Oracle: G-8(a) — Forged `SourceHistoryInventory` covering all scoped facts with empty
    /// or tampered `assertion_ids` must be rejected with `InvalidSourceHistoryInventory`.
    #[test]
    fn forged_source_history_with_wrong_assertion_ids_is_rejected() {
        let mounted = mount_pr02_fixture("/pr02-g8-forged");
        let forged = forged_complete_inventory_for_facts(
            &mounted.fixture.relation,
            &mounted.cut_id,
            &[
                "f_only_retracted_pred",
                "f_retracted_pred",
                "f_tomb",
                "r1",
                "r2",
            ],
        );
        let overlay = build_overlay(
            &mounted,
            "g8-forged-empty-ids",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );
        let mut req = default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        req.source_history = Some(&forged);

        let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::InvalidSourceHistoryInventory { .. })
            ),
            "expected Rejected(InvalidSourceHistoryInventory) for forged assertion_ids, got {out:?}"
        );
    }

    /// Oracle: G-8(b) — Authentic `SourceHistoryInventory` paired with an overlay targeting
    /// a nonexistent fact `"ghost"` must return `Rejected(NonexistentTarget)`, not
    /// `RequiresEvidence(IncompleteSourceHistory)`.
    #[test]
    fn authentic_source_history_with_ghost_target_rejects_as_nonexistent_target() {
        let mounted = mount_pr02_fixture("/pr02-g8-ghost");
        let authentic = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build authentic source history");
        let overlay = build_overlay(
            &mounted,
            "g8-ghost-target",
            vec![AssertionOverlayTarget::new("ghost", "run-a", 999).expect("ghost target")],
        );
        let mut req = default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        req.source_history = Some(&authentic);

        let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::NonexistentTarget {
                    fact_id,
                    assertion_id,
                }) if fact_id == "ghost" && *assertion_id == AssertionId::new("run-a", 999)
            ),
            "expected Rejected(NonexistentTarget) for ghost target with authentic inventory, got {out:?}"
        );
    }

    /// Oracle: G-9 — Malformed `"relation"` discriminator must be rejected identically by
    /// `build_source_history_inventory_from_assertions`, `build_source_history_inventory_from_cut`,
    /// and `resolve_parley_scenario`.
    #[test]
    fn malformed_relation_discriminator_rejected_consistently() {
        let lines = [
            r#"{"run":"run-a","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":123,"value":10}}"#,
            r#"{"run":"run-a","seq":2,"fact_id":"f2","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"items","value":20}}"#,
        ];
        let (fs, inventory, manifest, cut_id) = mount_inline_cut("/g9-malformed", "g9", &lines);
        let scanned = scan_verified_cut(&fs, "/g9-malformed", &manifest).expect("scan");
        let assertions: Vec<Assertion> = scanned
            .records
            .iter()
            .map(|r| parse_assertion(r).expect("parse"))
            .collect();

        let from_assertions =
            build_source_history_inventory_from_assertions("items", &cut_id, &assertions);
        assert!(
            matches!(from_assertions, Err(ResolveError::InvalidAssertion { .. })),
            "expected ResolveError::InvalidAssertion from assertions, got {from_assertions:?}"
        );

        let from_cut = build_source_history_inventory_from_cut(
            &fs,
            "/g9-malformed",
            &inventory,
            &manifest,
            "items",
        );
        assert!(
            matches!(
                from_cut,
                Err(CoverageError::Resolve(
                    ResolveError::InvalidAssertion { .. }
                ))
            ),
            "expected CoverageError::Resolve(InvalidAssertion) from cut, got {from_cut:?}"
        );

        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:g9").expect("scope");
        let overlay = AssertionOverlay::new(
            "g9-malformed-rel",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "g9".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f2", "run-a", 2).expect("target")],
        )
        .expect("overlay");
        let out = resolve_parley_scenario(
            &fs,
            "/g9-malformed",
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:g9",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            out.reason(),
            Some(ScenarioRefusalReason::InvalidNativeHistory { .. })
        ));
    }

    /// Oracle: G-9 — Conflicting `"relation"` discriminators on the same fact must be rejected
    /// identically by `build_source_history_inventory_from_assertions`,
    /// `build_source_history_inventory_from_cut`, and `resolve_parley_scenario`.
    #[test]
    fn conflicting_relation_discriminators_rejected_consistently() {
        let lines = [
            r#"{"run":"run-a","seq":1,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"items","value":10}}"#,
            r#"{"run":"run-a","seq":2,"fact_id":"f1","kind":"assert","effective_at":1,"observed_at":20,"payload":{"relation":"orders","value":20}}"#,
        ];
        let (fs, inventory, manifest, cut_id) = mount_inline_cut("/g9-conflict", "g9", &lines);
        let scanned = scan_verified_cut(&fs, "/g9-conflict", &manifest).expect("scan");
        let assertions: Vec<Assertion> = scanned
            .records
            .iter()
            .map(|r| parse_assertion(r).expect("parse"))
            .collect();

        let from_assertions =
            build_source_history_inventory_from_assertions("items", &cut_id, &assertions);
        assert!(
            matches!(from_assertions, Err(ResolveError::InvalidAssertion { .. })),
            "expected ResolveError::InvalidAssertion from assertions, got {from_assertions:?}"
        );

        let from_cut = build_source_history_inventory_from_cut(
            &fs,
            "/g9-conflict",
            &inventory,
            &manifest,
            "items",
        );
        assert!(
            matches!(
                from_cut,
                Err(CoverageError::Resolve(
                    ResolveError::InvalidAssertion { .. }
                ))
            ),
            "expected CoverageError::Resolve(InvalidAssertion) from cut, got {from_cut:?}"
        );

        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:g9").expect("scope");
        let overlay = AssertionOverlay::new(
            "g9-conflict-rel",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "g9".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f1", "run-a", 1).expect("target")],
        )
        .expect("overlay");
        let out = resolve_parley_scenario(
            &fs,
            "/g9-conflict",
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:g9",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            out.reason(),
            Some(ScenarioRefusalReason::InvalidNativeHistory { .. })
        ));
    }

    /// Oracle: G-8 — Forged `SourceHistoryInventory` with an extra bogus fact outside
    /// Bronze history is rejected with `InvalidSourceHistoryInventory`, while a permuted
    /// authentic inventory still resolves cleanly.
    #[test]
    fn extra_fact_in_source_history_rejected_and_permuted_authentic_inventory_accepted() {
        let mounted = mount_pr02_fixture("/pr02-g8-extra-and-permuted");
        let authentic = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build authentic source history");
        let overlay = build_overlay(
            &mounted,
            "g8-extra-fact",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );

        let mut with_extra = authentic.clone();
        for role in SourceHistoryRole::ALL {
            with_extra.entries.push(SourceRoleEntry {
                fact_id: "bogus_extra_fact".to_owned(),
                role,
                state: SourceRoleCoverageState::Complete,
                assertion_ids: Vec::new(),
            });
        }
        let mut extra_req =
            default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        extra_req.source_history = Some(&with_extra);
        let extra_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &extra_req);
        assert_eq!(extra_out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                extra_out.reason(),
                Some(ScenarioRefusalReason::InvalidSourceHistoryInventory { .. })
            ),
            "expected InvalidSourceHistoryInventory for extra bogus fact, got {extra_out:?}"
        );

        let mut permuted = authentic;
        permuted.entries.reverse();
        for entry in &mut permuted.entries {
            entry.assertion_ids.reverse();
        }
        let mut perm_req =
            default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        perm_req.source_history = Some(&permuted);
        let perm_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &perm_req);
        assert_eq!(
            perm_out.status(),
            CoverageDecisionStatus::Established,
            "permuted authentic inventory must remain valid, got {perm_out:?}"
        );
    }

    /// Oracle: G-8 + G-9 — Multi-relation cut with authentic `items` inventory targeting an
    /// `orders` fact reaches `Rejected(TargetRelationMismatch)` instead of `IncompleteSourceHistory`.
    #[test]
    fn authentic_relation_inventory_with_other_relation_target_rejects_as_relation_mismatch() {
        let lines = [
            r#"{"run":"run-a","seq":1,"fact_id":"f_items","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"items","value":10}}"#,
            r#"{"run":"run-a","seq":2,"fact_id":"f_orders","kind":"assert","effective_at":1,"observed_at":10,"payload":{"relation":"orders","value":20}}"#,
        ];
        let (fs, inventory, manifest, cut_id) = mount_inline_cut("/g8-multi-rel", "g8rel", &lines);
        let items_inv = build_source_history_inventory_from_cut(
            &fs,
            "/g8-multi-rel",
            &inventory,
            &manifest,
            "items",
        )
        .expect("build items source history");
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:g8rel").expect("scope");
        let overlay = AssertionOverlay::new(
            "g8-cross-relation-target",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "g8rel".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f_orders", "run-a", 2).expect("target")],
        )
        .expect("overlay");
        let out = resolve_parley_scenario(
            &fs,
            "/g8-multi-rel",
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:g8rel",
                source_history: Some(&items_inv),
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::TargetRelationMismatch {
                    target_relation,
                    actual_relation,
                    fact_id,
                    ..
                }) if target_relation == "items"
                    && actual_relation == "orders"
                    && fact_id == "f_orders"
            ),
            "expected TargetRelationMismatch, got {out:?}"
        );
    }

    /// Oracle: GB-6 — Blank (empty or whitespace-only) and NUL-containing `authorization_scope`
    /// must fail closed at precheck with `Rejected(ScopeBindingMismatch { field: "authorizationScope" })`
    /// even when an otherwise-valid F08 `SourceRehearsal` admission token is supplied.
    #[test]
    fn blank_or_nul_authorization_scope_rejected_with_admission_token() {
        let mounted = mount_pr02_fixture("/pr02-gb6-blank-with-token");
        let source_history = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build authentic source history");
        let (overlay, _value_tok, rehearsal_tok) = mint_f08_tokens(
            &mounted,
            &source_history,
            "gb6-blank-scope-with-token",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );

        let invalid_scopes = ["", "   \t\n", "scope:pr02\0evil", "\0"];
        for bad_scope in invalid_scopes {
            let mut req = default_request(
                &mounted,
                &overlay,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            req.authorization_scope = bad_scope;
            req.source_history = Some(&source_history);
            req.admission_token = Some(&rehearsal_tok);

            let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
            assert_eq!(
                out.status(),
                CoverageDecisionStatus::Rejected,
                "invalid authorization_scope {bad_scope:?} must be rejected"
            );
            assert!(
                matches!(
                    out.reason(),
                    Some(ScenarioRefusalReason::ScopeBindingMismatch { field, .. })
                        if *field == "authorizationScope"
                ),
                "expected ScopeBindingMismatch(authorizationScope) for {bad_scope:?}, got {out:?}"
            );
            let diag = out.consumer_diagnostic();
            assert!(!diag.message.contains("scope:pr02"));
            assert!(!diag.message.contains("evil"));
            assert!(!diag.message.contains("authorizationScope"));
        }
    }

    /// Oracle: GB-6 — Blank (empty or whitespace-only) and NUL-containing `authorization_scope`
    /// must fail closed at precheck with `Rejected(ScopeBindingMismatch { field: "authorizationScope" })`
    /// when no admission token is supplied.
    #[test]
    fn blank_or_nul_authorization_scope_rejected_without_admission_token() {
        let mounted = mount_pr02_fixture("/pr02-gb6-blank-no-token");
        let overlay = build_overlay(
            &mounted,
            "gb6-blank-scope-no-token",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );

        let invalid_scopes = ["", "   \t\n", "scope:pr02\0evil", "\0"];
        for bad_scope in invalid_scopes {
            let mut req = default_request(
                &mounted,
                &overlay,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            req.authorization_scope = bad_scope;

            let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
            assert_eq!(
                out.status(),
                CoverageDecisionStatus::Rejected,
                "invalid authorization_scope {bad_scope:?} must be rejected"
            );
            assert!(
                matches!(
                    out.reason(),
                    Some(ScenarioRefusalReason::ScopeBindingMismatch { field, .. })
                        if *field == "authorizationScope"
                ),
                "expected ScopeBindingMismatch(authorizationScope) for {bad_scope:?}, got {out:?}"
            );
            let diag = out.consumer_diagnostic();
            assert!(!diag.message.contains("scope:pr02"));
            assert!(!diag.message.contains("evil"));
            assert!(!diag.message.contains("authorizationScope"));
        }
    }

    /// Oracle: GB-6 — A non-empty `authorization_scope` that disagrees with the F08
    /// `OperationAdmissionToken`'s bound `(audience, populationScope)` digest must fail closed
    /// with `Rejected(OperationTokenRejected)` while the matching scope resolves cleanly.
    #[test]
    fn mismatched_authorization_scope_against_admission_token_rejected() {
        let mounted = mount_pr02_fixture("/pr02-gb6-mismatched-scope");
        let source_history = build_source_history_inventory_from_cut(
            &mounted.fs,
            &mounted.root,
            &mounted.inventory,
            &mounted.manifest,
            &mounted.fixture.relation,
        )
        .expect("build authentic source history");
        let (overlay, _value_tok, rehearsal_tok) = mint_f08_tokens(
            &mounted,
            &source_history,
            "gb6-mismatched-scope",
            vec![AssertionOverlayTarget::new("r1", "run-a", 2).expect("target")],
        );

        // Control: exact matching authorization_scope succeeds.
        let mut matching_req =
            default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        matching_req.source_history = Some(&source_history);
        matching_req.admission_token = Some(&rehearsal_tok);
        let matching_out = resolve_parley_scenario(&mounted.fs, &mounted.root, &matching_req);
        assert_eq!(
            matching_out.status(),
            CoverageDecisionStatus::Established,
            "matching authorization_scope must succeed, got {matching_out:?}"
        );

        let padded_scope = format!(" {} ", mounted.fixture.authorization_scope);
        let mismatched_scopes = ["scope:other-tenant", padded_scope.as_str()];
        for wrong_scope in mismatched_scopes {
            let mut req = default_request(
                &mounted,
                &overlay,
                DiagnosticDisclosurePolicy::RedactedGeneric,
            );
            req.authorization_scope = wrong_scope;
            req.source_history = Some(&source_history);
            req.admission_token = Some(&rehearsal_tok);

            let out = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
            assert_eq!(
                out.status(),
                CoverageDecisionStatus::Rejected,
                "mismatched authorization_scope {wrong_scope:?} must be rejected"
            );
            assert!(
                matches!(
                    out.reason(),
                    Some(ScenarioRefusalReason::OperationTokenRejected { .. })
                ),
                "expected OperationTokenRejected for {wrong_scope:?}, got {out:?}"
            );
            let diag = out.consumer_diagnostic();
            assert!(!diag.message.contains("other-tenant"));
            assert!(!diag.message.contains("audience:t02-test"));
        }
    }

    struct CountingFilesystem {
        inner: MemoryFilesystem,
        read_calls: Cell<u64>,
        bytes_read: Cell<u64>,
        paths_read: RefCell<BTreeSet<String>>,
    }

    impl CountingFilesystem {
        fn new(inner: MemoryFilesystem) -> Self {
            Self {
                inner,
                read_calls: Cell::new(0),
                bytes_read: Cell::new(0),
                paths_read: RefCell::new(BTreeSet::new()),
            }
        }

        fn read_calls(&self) -> u64 {
            self.read_calls.get()
        }

        fn bytes_read(&self) -> u64 {
            self.bytes_read.get()
        }

        fn paths_read(&self) -> BTreeSet<String> {
            self.paths_read.borrow().clone()
        }
    }

    impl Filesystem for CountingFilesystem {
        fn read(&self, path: &str) -> Result<Vec<u8>, FsError> {
            let bytes = self.inner.read(path)?;
            self.read_calls.set(self.read_calls.get() + 1);
            self.bytes_read
                .set(self.bytes_read.get() + u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            self.paths_read.borrow_mut().insert(path.to_owned());
            Ok(bytes)
        }

        fn read_at(&self, path: &str, window: ByteWindow) -> Result<Vec<u8>, FsError> {
            let bytes = self.inner.read_at(path, window)?;
            self.read_calls.set(self.read_calls.get() + 1);
            self.bytes_read
                .set(self.bytes_read.get() + u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            self.paths_read.borrow_mut().insert(path.to_owned());
            Ok(bytes)
        }

        fn metadata(&self, path: &str) -> Result<Metadata, FsError> {
            self.inner.metadata(path)
        }

        fn list_dir(&self, path: &str) -> Result<Vec<String>, FsError> {
            self.inner.list_dir(path)
        }

        fn canonicalize(&self, path: &str) -> Result<String, FsError> {
            self.inner.canonicalize(path)
        }

        fn create_dir_all(&mut self, path: &str, access: Access) -> Result<(), FsError> {
            self.inner.create_dir_all(path, access)
        }

        fn create_new(&mut self, path: &str, bytes: &[u8], access: Access) -> Result<(), FsError> {
            self.inner.create_new(path, bytes, access)
        }

        fn append(&mut self, path: &str, bytes: &[u8], if_absent: IfAbsent) -> Result<(), FsError> {
            self.inner.append(path, bytes, if_absent)
        }

        fn hard_link(&mut self, existing: &str, new: &str) -> Result<(), FsError> {
            self.inner.hard_link(existing, new)
        }

        fn remove_file(&mut self, path: &str) -> Result<(), FsError> {
            self.inner.remove_file(path)
        }

        fn remove_dir_all(&mut self, path: &str) -> Result<(), FsError> {
            self.inner.remove_dir_all(path)
        }
    }

    fn mount_synthetic_facts_cut(
        root: &str,
        namespace: &str,
        fact_count: usize,
    ) -> (
        MemoryFilesystem,
        AuthoritativeInventory,
        CutManifest,
        String,
        Vec<Assertion>,
    ) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let path = format!("{root}/history/facts.jsonl");
        fs.create_dir_all(&format!("{root}/history"), Access::Default)
            .expect("mkdir");
        let mut body = Vec::with_capacity(fact_count * 128);
        for i in 0..fact_count {
            let line = format!(
                "{{\"run\":\"run-a\",\"seq\":{},\"fact_id\":\"f_{i:04}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{{\"relation\":\"items\",\"value\":{i}}}}}\n",
                i + 1
            );
            body.extend_from_slice(line.as_bytes());
        }
        fs.create_new(&path, &body, Access::Default)
            .expect("write synthetic facts");
        let inputs = vec![CaptureInput {
            logical_name: "history/facts.jsonl".to_owned(),
            path,
            source: CutFileSource::History,
        }];
        let inventory =
            pin_authoritative_inventory(&fs, namespace, "auth/v1", &inputs).expect("pin inventory");
        let manifest = capture_manifest(&fs, namespace, &inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("scan cut");
        let assertions: Vec<Assertion> = scanned
            .records
            .iter()
            .map(|r| parse_assertion(r).expect("parse assertion"))
            .collect();
        (fs, inventory, manifest, scanned.cut_id, assertions)
    }

    /// Oracle: CR-24 — 3,276 facts emit 16,380 entries (<= `MAX_SOURCE_ROLES_ENTRIES` = 16,384);
    /// both builders succeed, produce canonicalizable/digestible inventories, and resolve cleanly.
    #[test]
    fn source_history_builders_accept_3276_facts_at_format_limit() {
        let (fs, inventory, manifest, cut_id, assertions) =
            mount_synthetic_facts_cut("/cr24-3276", "cr24", 3_276);

        let from_assertions =
            build_source_history_inventory_from_assertions("items", &cut_id, &assertions)
                .expect("3,276 facts fit within MAX_SOURCE_ROLES_ENTRIES");
        let from_cut = build_source_history_inventory_from_cut(
            &fs,
            "/cr24-3276",
            &inventory,
            &manifest,
            "items",
        )
        .expect("3,276 facts fit within MAX_SOURCE_ROLES_ENTRIES from cut");

        assert_eq!(from_assertions.entries.len(), 3_276 * 5);
        assert!(from_assertions.entries.len() <= MAX_SOURCE_ROLES_ENTRIES);
        assert_eq!(from_assertions, from_cut);
        assert!(from_assertions.canonicalize().is_ok());
        assert!(from_assertions.canonical_digest_hex().is_ok());

        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:cr24").expect("scope");
        let overlay = AssertionOverlay::new(
            "cr24-3276-resolve",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "cr24".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f_0000", "run-a", 1).expect("target")],
        )
        .expect("overlay");

        let out = resolve_parley_scenario(
            &fs,
            "/cr24-3276",
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:cr24",
                source_history: Some(&from_cut),
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
        );
        assert_eq!(
            out.status(),
            CoverageDecisionStatus::Established,
            "3,276-fact inventory must resolve cleanly, got {out:?}"
        );
    }

    /// Oracle: CR-24 — 3,277 facts would emit 16,385 entries (> `MAX_SOURCE_ROLES_ENTRIES` = 16,384);
    /// both public builders must fail closed before returning an un-canonicalizable inventory.
    #[test]
    fn source_history_builders_reject_3277_facts_exceeding_format_limit() {
        let (fs, inventory, manifest, cut_id, assertions) =
            mount_synthetic_facts_cut("/cr24-3277", "cr24", 3_277);

        let from_assertions =
            build_source_history_inventory_from_assertions("items", &cut_id, &assertions);
        assert!(
            matches!(
                from_assertions,
                Err(ResolveError::SourceHistoryInventory(
                    OperationError::LimitExceeded {
                        limit: "maxSourceRolesEntries",
                        observed: 16_385,
                        max: MAX_SOURCE_ROLES_ENTRIES,
                    }
                ))
            ),
            "3,277 facts (16,385 entries > 16,384) must return LimitExceeded from assertions, got {from_assertions:?}"
        );

        let from_cut = build_source_history_inventory_from_cut(
            &fs,
            "/cr24-3277",
            &inventory,
            &manifest,
            "items",
        );
        assert!(
            matches!(
                from_cut,
                Err(CoverageError::Resolve(
                    ResolveError::SourceHistoryInventory(OperationError::LimitExceeded {
                        limit: "maxSourceRolesEntries",
                        observed: 16_385,
                        max: MAX_SOURCE_ROLES_ENTRIES,
                    })
                ))
            ),
            "3,277 facts (16,385 entries > 16,384) must return LimitExceeded from cut, got {from_cut:?}"
        );
    }

    /// Oracle: CR-24 — `build_source_history_inventory_from_assertions` must also reject
    /// invalid `cut_id` or `relation` values that fail `SourceHistoryInventory::canonicalize`.
    #[test]
    fn source_history_builder_from_assertions_validates_format_invariants() {
        let (_fs, _inventory, _manifest, cut_id, assertions) =
            mount_synthetic_facts_cut("/cr24-format", "cr24", 1);

        let bad_cut = build_source_history_inventory_from_assertions(
            "items",
            "not-a-64-hex-sha256",
            &assertions,
        );
        assert!(
            matches!(bad_cut, Err(ResolveError::SourceHistoryInventory(_))),
            "invalid cut_id must return ResolveError::SourceHistoryInventory, got {bad_cut:?}"
        );

        let bad_rel = build_source_history_inventory_from_assertions("", &cut_id, &assertions);
        assert!(
            matches!(bad_rel, Err(ResolveError::SourceHistoryInventory(_))),
            "empty relation must return ResolveError::SourceHistoryInventory, got {bad_rel:?}"
        );
    }

    fn mount_multi_file_cut(
        root: &str,
        namespace: &str,
        files: &[(&str, &[u8])],
    ) -> (
        MemoryFilesystem,
        AuthoritativeInventory,
        CutManifest,
        String,
        String,
    ) {
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let mut inputs = Vec::with_capacity(files.len());
        for (logical_name, bytes) in files {
            let path = format!("{root}/{logical_name}");
            if let Some((parent, _)) = path.rsplit_once('/')
                && !parent.is_empty()
            {
                fs.create_dir_all(parent, Access::Default)
                    .expect("create parent dir");
            }
            fs.create_new(&path, bytes, Access::Default)
                .expect("create file");
            inputs.push(CaptureInput {
                logical_name: (*logical_name).to_owned(),
                path,
                source: CutFileSource::History,
            });
        }
        let inventory =
            pin_authoritative_inventory(&fs, namespace, "auth/v1", &inputs).expect("pin inventory");
        let manifest = capture_manifest(&fs, namespace, &inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("baseline scan");
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, &format!("scope:{namespace}"))
                .expect("scope");
        (fs, inventory, manifest, scanned.cut_id, scope_digest)
    }

    fn make_synthetic_jsonl(run: &str, fact_prefix: &str, count: u64, pad: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 1..=count {
            let line = if pad {
                format!(
                    "{{\"run\":\"{run}\",\"seq\":{i},\"fact_id\":\"{fact_prefix}_{i:04}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{{\"relation\":\"items\",\"value\":{i},\"pad\":\"0123456789abcdef\"}}}}\n"
                )
            } else {
                format!(
                    "{{\"run\":\"{run}\",\"seq\":{i},\"fact_id\":\"{fact_prefix}_{i:04}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{{\"relation\":\"items\",\"value\":{i}}}}}\n"
                )
            };
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    /// Oracle: CR-25 — `resolve_parley_scenario` enforces `budget.max_assertions` while scanning
    /// so scanning stops on the first chunk that exceeds the limit without reading remaining
    /// chunks or subsequent files.
    #[test]
    fn max_assertions_budget_stops_scanning_before_reading_remaining_chunks_and_files() {
        let root = "/cr25-bounded";
        let file1 = make_synthetic_jsonl("run-a", "f", 1_500, true);
        assert!(
            file1.len() > usize::try_from(CHUNK_BYTES).expect("u32 fits") * 2,
            "file1 must span multiple chunks to probe bounded streaming reads"
        );
        let file2 = make_synthetic_jsonl("run-b", "g", 10, false);
        let file3 = make_synthetic_jsonl("run-c", "h", 10, false);

        let (fs, inventory, manifest, cut_id, scope_digest) = mount_multi_file_cut(
            root,
            "cr25",
            &[
                ("history/01_large.jsonl", &file1),
                ("history/02_never_read.jsonl", &file2),
                ("history/03_never_read.jsonl", &file3),
            ],
        );
        let overlay = AssertionOverlay::new(
            "cr25-budget-probe",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "cr25".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f_0001", "run-a", 1).expect("target")],
        )
        .expect("overlay");

        let counting_fs = CountingFilesystem::new(fs);
        let out = resolve_parley_scenario(
            &counting_fs,
            root,
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:cr25",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget {
                    max_targets: 1,
                    max_assertions: 2,
                    max_facts: 100,
                },
            },
        );

        assert_eq!(out.status(), CoverageDecisionStatus::Rejected);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::BudgetExceeded {
                    limit: "maxAssertions",
                    observed: 3,
                    max: 2,
                })
            ),
            "expected BudgetExceeded(maxAssertions, observed=3, max=2), got {out:?}"
        );
        assert_eq!(
            counting_fs.read_calls(),
            1,
            "bounded scanner must stop after the first chunk once max_assertions is exceeded"
        );
        assert!(
            counting_fs.bytes_read() <= u64::from(CHUNK_BYTES),
            "bounded scanner read {} bytes, exceeding single chunk cap {}",
            counting_fs.bytes_read(),
            CHUNK_BYTES
        );
        assert_eq!(
            counting_fs.paths_read(),
            BTreeSet::from([format!("{root}/history/01_large.jsonl")]),
            "subsequent files must never be read after budget is exceeded"
        );
    }

    /// Oracle: CR-25 — Missing or truncated later prefix files still yield
    /// `RequiresEvidence(IncompletePrefix)` before reading any file content even when
    /// `budget.max_assertions` is smaller than the first file's record count.
    #[test]
    fn max_assertions_budget_still_surfaces_missing_later_prefix_as_requires_evidence() {
        let root = "/cr25-incomplete";
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        fs.create_dir_all(&format!("{root}/history"), Access::Default)
            .expect("mkdir");

        let mut file1 = Vec::new();
        for i in 1..=20u64 {
            let line = format!(
                "{{\"run\":\"run-a\",\"seq\":{i},\"fact_id\":\"f_{i:04}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{{\"relation\":\"items\",\"value\":{i}}}}}\n"
            );
            file1.extend_from_slice(line.as_bytes());
        }
        let file2 = b"{\"run\":\"run-b\",\"seq\":1,\"fact_id\":\"g_0001\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"relation\":\"items\",\"value\":1}}\n";

        let p1 = format!("{root}/history/01_first.jsonl");
        let p2 = format!("{root}/history/02_missing.jsonl");
        fs.create_new(&p1, &file1, Access::Default)
            .expect("create file1");
        fs.create_new(&p2, file2, Access::Default)
            .expect("create file2");

        let inputs = vec![
            CaptureInput {
                logical_name: "history/01_first.jsonl".to_owned(),
                path: p1,
                source: CutFileSource::History,
            },
            CaptureInput {
                logical_name: "history/02_missing.jsonl".to_owned(),
                path: p2.clone(),
                source: CutFileSource::History,
            },
        ];
        let inventory =
            pin_authoritative_inventory(&fs, "cr25m", "auth/v1", &inputs).expect("pin inventory");
        let manifest = capture_manifest(&fs, "cr25m", &inputs).expect("capture manifest");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("baseline scan");
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:cr25m").expect("scope");
        let overlay = AssertionOverlay::new(
            "cr25-missing-probe",
            OverlayBinding {
                base_cut_digest: scanned.cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "cr25m".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f_0001", "run-a", 1).expect("target")],
        )
        .expect("overlay");

        fs.remove_file(&p2).expect("remove second file");
        let counting_fs = CountingFilesystem::new(fs);
        let out = resolve_parley_scenario(
            &counting_fs,
            root,
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:cr25m",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget {
                    max_targets: 1,
                    max_assertions: 2,
                    max_facts: 100,
                },
            },
        );

        assert_eq!(out.status(), CoverageDecisionStatus::RequiresEvidence);
        assert!(
            matches!(
                out.reason(),
                Some(ScenarioRefusalReason::IncompletePrefix { logical_name, .. })
                    if logical_name == "history/02_missing.jsonl"
            ),
            "expected RequiresEvidence(IncompletePrefix), got {out:?}"
        );
        assert_eq!(
            counting_fs.read_calls(),
            0,
            "metadata pre-check must surface missing prefix before reading any file content"
        );
    }

    /// Oracle: CR-25 — Exact `max_assertions` boundary accepts cuts with blank lines and
    /// idempotent duplicate `(run, seq)` records whose unique count equals `max_assertions`,
    /// while `max_assertions - 1` rejects with `BudgetExceeded`.
    #[test]
    fn max_assertions_budget_handles_exact_boundary_blanks_and_idempotent_duplicates() {
        let root = "/cr25-exact";
        let file1 = concat!(
            "\n",
            "   \n",
            "{\"run\":\"run-a\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"relation\":\"items\",\"value\":10}}\n",
            "{\"seq\":1,\"run\":\"run-a\",\"fact_id\":\"f1\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"value\":10,\"relation\":\"items\"}}\n",
        );
        let file2 = concat!(
            "{\"run\":\"run-a\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"relation\":\"items\",\"value\":10}}\n",
            "{\"run\":\"run-a\",\"seq\":2,\"fact_id\":\"f2\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"relation\":\"items\",\"value\":20}}\n",
        );
        let (fs, inventory, manifest, cut_id, scope_digest) = mount_multi_file_cut(
            root,
            "cr25e",
            &[
                ("history/01.jsonl", file1.as_bytes()),
                ("history/02.jsonl", file2.as_bytes()),
            ],
        );
        let overlay = AssertionOverlay::new(
            "cr25-exact-probe",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "cr25e".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f1", "run-a", 1).expect("target")],
        )
        .expect("overlay");

        let run_with_limit = |max_assertions| {
            resolve_parley_scenario(
                &fs,
                root,
                &ScenarioResolutionRequest {
                    inventory: &inventory,
                    manifest: &manifest,
                    overlay: &overlay,
                    relation: "items",
                    authorization_scope: "scope:cr25e",
                    source_history: None,
                    admission_token: None,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    budget: ScenarioResolutionBudget {
                        max_targets: 1,
                        max_assertions,
                        max_facts: 10,
                    },
                },
            )
        };

        let ok_out = run_with_limit(2);
        assert_eq!(
            ok_out.status(),
            CoverageDecisionStatus::Established,
            "2 unique records + blanks + duplicates must pass max_assertions=2, got {ok_out:?}"
        );

        let err_out = run_with_limit(1);
        assert_eq!(err_out.status(), CoverageDecisionStatus::Rejected);
        assert!(matches!(
            err_out.reason(),
            Some(ScenarioRefusalReason::BudgetExceeded {
                limit: "maxAssertions",
                observed: 2,
                max: 1,
            })
        ));
    }

    /// Oracle: CR-26 — Indexed role completeness preserves distinct `IncompleteSourceHistory`
    /// (missing / omitted role) vs `RedactedSourceHistory` (redacted role) outcomes and
    /// canonical role precedence at the 3,276-fact (16,380-entry) format ceiling.
    #[test]
    fn indexed_role_completeness_preserves_missing_and_redacted_outcomes_at_scale() {
        let (fs, inventory, manifest, cut_id, _assertions) =
            mount_synthetic_facts_cut("/cr26-scale", "cr26", 3_276);
        let base_inv = build_source_history_inventory_from_cut(
            &fs,
            "/cr26-scale",
            &inventory,
            &manifest,
            "items",
        )
        .expect("build 3,276-fact source history");
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:cr26").expect("scope");
        let overlay = AssertionOverlay::new(
            "cr26-scale-probe",
            OverlayBinding {
                base_cut_digest: cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "cr26".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f_3275", "run-a", 3_276).expect("target")],
        )
        .expect("overlay");
        let resolve_with = |hist: &SourceHistoryInventory| {
            resolve_parley_scenario(
                &fs,
                "/cr26-scale",
                &ScenarioResolutionRequest {
                    inventory: &inventory,
                    manifest: &manifest,
                    overlay: &overlay,
                    relation: "items",
                    authorization_scope: "scope:cr26",
                    source_history: Some(hist),
                    admission_token: None,
                    disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                    budget: ScenarioResolutionBudget::DEFAULT,
                },
            )
        };

        // 1. Missing state on last fact's Tombstoned role -> IncompleteSourceHistory.
        let mut missing_inv = base_inv.clone();
        missing_inv
            .entries
            .iter_mut()
            .find(|e| e.fact_id == "f_3275" && e.role == SourceHistoryRole::Tombstoned)
            .expect("find last tombstoned entry")
            .state = SourceRoleCoverageState::Missing;
        let missing_out = resolve_with(&missing_inv);
        assert_eq!(
            missing_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            missing_out.reason(),
            Some(ScenarioRefusalReason::IncompleteSourceHistory {
                fact_id,
                role: SourceHistoryRole::Tombstoned,
                ..
            }) if fact_id == "f_3275"
        ));

        // 2. Omitted entry for last fact's Excluded role -> IncompleteSourceHistory.
        let mut omitted_inv = base_inv.clone();
        omitted_inv
            .entries
            .retain(|e| !(e.fact_id == "f_3275" && e.role == SourceHistoryRole::Excluded));
        let omitted_out = resolve_with(&omitted_inv);
        assert_eq!(
            omitted_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            omitted_out.reason(),
            Some(ScenarioRefusalReason::IncompleteSourceHistory {
                fact_id,
                role: SourceHistoryRole::Excluded,
                ..
            }) if fact_id == "f_3275"
        ));

        // 3. Redacted state on last fact's Tombstoned role -> RedactedSourceHistory.
        let mut redacted_inv = base_inv;
        redacted_inv
            .entries
            .iter_mut()
            .find(|e| e.fact_id == "f_3275" && e.role == SourceHistoryRole::Tombstoned)
            .expect("find last tombstoned entry")
            .state = SourceRoleCoverageState::Redacted;
        let redacted_out = resolve_with(&redacted_inv);
        assert_eq!(
            redacted_out.status(),
            CoverageDecisionStatus::RequiresEvidence
        );
        assert!(matches!(
            redacted_out.reason(),
            Some(ScenarioRefusalReason::RedactedSourceHistory {
                fact_id,
                role: SourceHistoryRole::Tombstoned,
                ..
            }) if fact_id == "f_3275"
        ));
    }

    /// Oracle: CR-25 — Direct `scan_verified_cut_with_limit` contract: stops after one chunk
    /// on overflow, handles `max_records = 0` on empty vs non-empty cuts, and matches
    /// `scan_verified_cut` when within limit.
    #[test]
    fn scan_verified_cut_with_limit_enforces_bound_and_zero_limit() {
        let root = "/cr25-direct";
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        fs.create_dir_all(&format!("{root}/history"), Access::Default)
            .expect("mkdir");

        let mut file1 = Vec::with_capacity(1_200 * 140);
        for i in 1..=1_200u64 {
            let line = format!(
                "{{\"run\":\"run-a\",\"seq\":{i},\"fact_id\":\"f_{i:04}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{{\"relation\":\"items\",\"value\":{i},\"pad\":\"0123456789abcdef\"}}}}\n"
            );
            file1.extend_from_slice(line.as_bytes());
        }
        let file2 = b"{\"run\":\"run-b\",\"seq\":1,\"fact_id\":\"g_0001\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"relation\":\"items\",\"value\":1}}\n";

        let p1 = format!("{root}/history/01.jsonl");
        let p2 = format!("{root}/history/02.jsonl");
        fs.create_new(&p1, &file1, Access::Default)
            .expect("create file1");
        fs.create_new(&p2, file2, Access::Default)
            .expect("create file2");

        let inputs = vec![
            CaptureInput {
                logical_name: "history/01.jsonl".to_owned(),
                path: p1.clone(),
                source: CutFileSource::History,
            },
            CaptureInput {
                logical_name: "history/02.jsonl".to_owned(),
                path: p2,
                source: CutFileSource::History,
            },
        ];
        let manifest = capture_manifest(&fs, "cr25d", &inputs).expect("capture");

        let counting_fs = CountingFilesystem::new(fs);
        let err = scan_verified_cut_with_limit(&counting_fs, root, &manifest, 2)
            .expect_err("limit 2 must reject 1,201-record cut");
        assert_eq!(
            err,
            ScanError::RecordLimitExceeded {
                observed: 3,
                max: 2
            }
        );
        assert_eq!(counting_fs.read_calls(), 1);
        assert_eq!(counting_fs.paths_read(), BTreeSet::from([p1]));

        let zero_err = scan_verified_cut_with_limit(&counting_fs, root, &manifest, 0)
            .expect_err("limit 0 must reject non-empty cut");
        assert_eq!(
            zero_err,
            ScanError::RecordLimitExceeded {
                observed: 1,
                max: 0
            }
        );

        let full = scan_verified_cut(&counting_fs, root, &manifest).expect("full scan");
        let exact = scan_verified_cut_with_limit(&counting_fs, root, &manifest, 1_201)
            .expect("exact limit scan");
        assert_eq!(full, exact);

        let empty_fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        let empty_manifest = capture_manifest(&empty_fs, "empty", &[]).expect("empty manifest");
        let empty_ok = scan_verified_cut_with_limit(&empty_fs, "/", &empty_manifest, 0)
            .expect("limit 0 accepts empty cut");
        assert_eq!(empty_ok.records.len(), 0);
    }

    /// Oracle: CR-1 — `ResolvedScenario::verify_provenance` MUST accept genuine resolver
    /// outputs and reject any mutation to any public field (`is_counterfactual`,
    /// `scenario_id`, `overlay_digest`, `base_cut_id`, `inventory_digest`, `verified_cut`,
    /// `baseline_rows`, `baseline_evidence`, `branch_rows`, or `trace`).
    #[test]
    fn resolved_scenario_provenance_seal_detects_every_field_mutation() {
        let mounted = mount_pr02_fixture("/cr1-provenance");
        let case = &mounted.fixture.scenarios[0];
        let targets: Vec<AssertionOverlayTarget> = case
            .targets
            .iter()
            .map(|t| {
                AssertionOverlayTarget::new(t.fact_id.clone(), t.run.clone(), t.seq)
                    .expect("valid target")
            })
            .collect();
        let overlay = build_overlay(&mounted, &case.id, targets);
        let req = default_request(&mounted, &overlay, DiagnosticDisclosurePolicy::FullInternal);
        let outcome = resolve_parley_scenario(&mounted.fs, &mounted.root, &req);
        let genuine = outcome.as_resolved().expect("genuine scenario resolves");
        assert!(genuine.verify_provenance());
        assert_eq!(genuine.provenance_digest().len(), 64);
        assert!(genuine.source_history_digest().is_some());

        let mut bad_cf = genuine.clone();
        bad_cf.is_counterfactual = false;
        assert!(!bad_cf.verify_provenance(), "is_counterfactual mutation");

        let mut bad_sid = genuine.clone();
        bad_sid.scenario_id.push('x');
        assert!(!bad_sid.verify_provenance(), "scenario_id mutation");

        let mut bad_od = genuine.clone();
        bad_od.overlay_digest = "0".repeat(64);
        assert!(!bad_od.verify_provenance(), "overlay_digest mutation");

        let mut bad_cut = genuine.clone();
        bad_cut.base_cut_id = "0".repeat(64);
        assert!(!bad_cut.verify_provenance(), "base_cut_id mutation");

        let mut bad_inv = genuine.clone();
        bad_inv.inventory_digest = "0".repeat(64);
        assert!(!bad_inv.verify_provenance(), "inventory_digest mutation");

        let mut bad_verified_cut = genuine.clone();
        bad_verified_cut.verified_cut.namespace.push('x');
        assert!(
            !bad_verified_cut.verify_provenance(),
            "verified_cut mutation"
        );

        let mut bad_base_rows = genuine.clone();
        bad_base_rows.baseline_rows.pop();
        assert!(!bad_base_rows.verify_provenance(), "baseline_rows mutation");

        let mut bad_base_ev = genuine.clone();
        bad_base_ev.baseline_evidence.pop();
        assert!(
            !bad_base_ev.verify_provenance(),
            "baseline_evidence mutation"
        );

        let mut bad_branch_rows = genuine.clone();
        bad_branch_rows.branch_rows.pop();
        assert!(!bad_branch_rows.verify_provenance(), "branch_rows mutation");

        let mut bad_trace = genuine.clone();
        bad_trace.trace.facts.pop();
        assert!(!bad_trace.verify_provenance(), "trace mutation");
    }

    /// Oracle: CR-3 — `verify_and_scan_cut_with_limit_cancellable` and
    /// `resolve_parley_scenario_cancellable` MUST stop after the first chunk read when
    /// cancellation fires, never reading remaining chunks of a multi-chunk file or
    /// subsequent files.
    #[test]
    fn cancellable_scan_and_scenario_stop_after_first_chunk_without_reading_remaining_chunks_or_files()
     {
        let root = "/cr3-multichunk";
        let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
        fs.create_dir_all(&format!("{root}/history"), Access::Default)
            .expect("mkdir");

        // File 1 exceeds 2 * CHUNK_BYTES so scanning it requires multiple `read_at` chunks.
        let mut file1 = Vec::with_capacity(1_200 * 140);
        for i in 1..=1_200u64 {
            let line = format!(
                "{{\"run\":\"run-a\",\"seq\":{i},\"fact_id\":\"f_{i:04}\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{{\"relation\":\"items\",\"value\":{i},\"pad\":\"0123456789abcdef\"}}}}\n"
            );
            file1.extend_from_slice(line.as_bytes());
        }
        assert!(file1.len() > usize::try_from(CHUNK_BYTES).expect("chunk") * 2);

        let file2 = b"{\"run\":\"run-b\",\"seq\":1,\"fact_id\":\"g_0001\",\"kind\":\"assert\",\"effective_at\":1,\"observed_at\":10,\"payload\":{\"relation\":\"items\",\"value\":1}}\n";

        let p1 = format!("{root}/history/01.jsonl");
        let p2 = format!("{root}/history/02.jsonl");
        fs.create_new(&p1, &file1, Access::Default)
            .expect("create file1");
        fs.create_new(&p2, file2, Access::Default)
            .expect("create file2");

        let inputs = vec![
            CaptureInput {
                logical_name: "history/01.jsonl".to_owned(),
                path: p1.clone(),
                source: CutFileSource::History,
            },
            CaptureInput {
                logical_name: "history/02.jsonl".to_owned(),
                path: p2,
                source: CutFileSource::History,
            },
        ];
        let manifest = capture_manifest(&fs, "cr3-ns", &inputs).expect("capture");
        let inventory =
            pin_authoritative_inventory(&fs, "cr3-ns", "auth:cr3", &inputs).expect("pin inventory");
        let scanned = scan_verified_cut(&fs, root, &manifest).expect("baseline scan");
        let scope_digest =
            compute_inventory_scope_digest(&inventory.digest, "scope:cr3").expect("scope");
        let overlay = AssertionOverlay::new(
            "scen:cr3-chunk",
            OverlayBinding {
                base_cut_digest: scanned.cut_id,
                provider: PARLEY_PROVIDER_KIND.to_owned(),
                namespace: "cr3-ns".to_owned(),
                relation: "items".to_owned(),
                scope_digest,
            },
            vec![AssertionOverlayTarget::new("f_0001", "run-a", 1).expect("valid target")],
        )
        .expect("construct valid overlay");

        // 1. Direct `verify_and_scan_cut_with_limit_cancellable` stops after chunk #1.
        let counting_scan = CountingFilesystem::new(fs.clone());
        let scan_err = verify_and_scan_cut_with_limit_cancellable(
            &counting_scan,
            root,
            &manifest,
            usize::MAX,
            || counting_scan.read_calls() >= 1,
        )
        .expect_err("mid-chunk cancellation must return ScanError::Cancelled");
        assert_eq!(scan_err, ScanError::Cancelled);
        assert_eq!(counting_scan.read_calls(), 1);
        assert_eq!(counting_scan.paths_read(), BTreeSet::from([p1.clone()]));

        // 2. `resolve_parley_scenario_cancellable` stops after chunk #1.
        let scenario_fs = CountingFilesystem::new(fs);
        let scenario_err = resolve_parley_scenario_cancellable(
            &scenario_fs,
            root,
            &ScenarioResolutionRequest {
                inventory: &inventory,
                manifest: &manifest,
                overlay: &overlay,
                relation: "items",
                authorization_scope: "scope:cr3",
                source_history: None,
                admission_token: None,
                disclosure_policy: DiagnosticDisclosurePolicy::FullInternal,
                budget: ScenarioResolutionBudget::DEFAULT,
            },
            || scenario_fs.read_calls() >= 1,
        )
        .expect_err("mid-chunk cancellation must return Err(ScenarioCancelled)");
        assert_eq!(scenario_err, ScenarioCancelled);
        assert_eq!(scenario_fs.read_calls(), 1);
        assert_eq!(scenario_fs.paths_read(), BTreeSet::from([p1]));
    }
}
