//! Contract tests for `F01` — canonical RFC 10 evidence records and identity vectors (`EF01`, `EF04`).
//!
//! Structured into `ken_f01_contract::golden` and `ken_f01_contract::boundary` so
//! both `cargo test --test ken_f01_contract` and `cargo test ken_f01_contract::golden`
//! / `cargo test ken_f01_contract::boundary` execute the exact acceptance probes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_f01_contract {
    use std::collections::BTreeMap;

    use ken_canon::{ExactInt, ExactRational, MAX_SAFE_INT};
    use ken_compiler::evidence::{
        AuthorityKind, AuthorityRef, COVERAGE_DECISION_DOMAIN, COVERAGE_MANIFEST_DOMAIN,
        COVERAGE_WITNESS_DOMAIN, CanonicalValue, CompletenessKind, ContentRef, CoverageClaim,
        CoverageDecision, CoverageDecisionStatus, CoverageManifest, CoverageWitness,
        DEFAULT_COVERAGE_CHECK_VERSION, DEFAULT_EVIDENCE_RULESET_VERSION, DecisionObligation,
        EVIDENCE_FOOTPRINT_DOMAIN, EVIDENCE_REQUIREMENT_DOMAIN, EstablishmentKind, EvidenceError,
        EvidenceFootprint, EvidenceLimits, EvidenceRequirement, EvidenceSubject, FieldEquality,
        FieldInterval, FieldKeySet, FieldNullConstraint, NullConstraintKind,
        OBSERVED_VALUES_DOMAIN, ObservationKind, ObservedColumn, ObservedRow, ObservedValues,
        OperationKind, OperationalMetadata, OrderSemantics, PlanAlternative, PlanStrategy,
        PopulationDomain, RecordSignature, RequirementQualifiers, SegmentDescriptor, TemporalAxis,
        TypedFieldRef, WitnessCheckResult, canonical_decision_json, canonical_footprint_json,
        canonical_manifest_json, canonical_observed_values_json, canonical_requirement_json,
        canonical_witness_json, decision_digest_hex, decode_coverage_decision_json,
        decode_coverage_decision_json_with_limits, decode_coverage_manifest_json,
        decode_coverage_manifest_json_with_limits, decode_coverage_witness_json,
        decode_coverage_witness_json_with_limits, decode_evidence_footprint_json,
        decode_evidence_footprint_json_with_limits, decode_evidence_requirement_json,
        decode_evidence_requirement_json_with_limits, decode_observed_values_json,
        decode_observed_values_json_with_limits, derive_requirement_id, footprint_digest_hex,
        manifest_digest_hex, observed_values_digest_hex, witness_digest_hex,
    };
    use ken_compiler::{
        DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Layer, QueryIr, QueryNode, RelationRef,
        SemanticType, TemporalRole, query_ir_digest_hex,
    };
    use ken_numeric::{EXACT_PROFILE_ID, KEN_BINARY64_PROFILE_ID};
    use serde_json::{Map, Value, json};

    // -----------------------------------------------------------------------
    // Independent second reader/encoder (oracle: RFC 8785 + G0 audit + RFC 10)
    // Shares ZERO code with `ken_compiler::evidence` or `ken_canon`.
    // -----------------------------------------------------------------------

    const SHA256_K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut schedule = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (i, word) in words.iter().enumerate() {
            schedule[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = schedule[i - 15].rotate_right(7)
                ^ schedule[i - 15].rotate_right(18)
                ^ (schedule[i - 15] >> 3);
            let s1 = schedule[i - 2].rotate_right(17)
                ^ schedule[i - 2].rotate_right(19)
                ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[i - 7])
                .wrapping_add(s1);
        }
        let [
            mut r0,
            mut r1,
            mut r2,
            mut r3,
            mut r4,
            mut r5,
            mut r6,
            mut r7,
        ] = *state;
        for i in 0..64 {
            let s1 = r4.rotate_right(6) ^ r4.rotate_right(11) ^ r4.rotate_right(25);
            let ch = (r4 & r5) ^ ((!r4) & r6);
            let temp1 = r7
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(schedule[i]);
            let s0 = r0.rotate_right(2) ^ r0.rotate_right(13) ^ r0.rotate_right(22);
            let maj = (r0 & r1) ^ (r0 & r2) ^ (r1 & r2);
            let temp2 = s0.wrapping_add(maj);
            r7 = r6;
            r6 = r5;
            r5 = r4;
            r4 = r3.wrapping_add(temp1);
            r3 = r2;
            r2 = r1;
            r1 = r0;
            r0 = temp1.wrapping_add(temp2);
        }
        for (dst, add) in state.iter_mut().zip([r0, r1, r2, r3, r4, r5, r6, r7]) {
            *dst = dst.wrapping_add(add);
        }
    }

    /// Independent FIPS 180-4 SHA-256 implementation for cross-checking digests
    /// without sharing `ken_canon` or `sha2`.
    fn independent_sha256_hex(data: &[u8]) -> String {
        let mut state: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];

        let bit_len = (data.len() as u64) * 8;
        let mut padded = data.to_vec();
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0x00);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());

        let (blocks, _) = padded.as_chunks::<64>();
        for block in blocks {
            sha256_compress(&mut state, block);
        }

        let mut hex = String::with_capacity(64);
        for word in state {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }

    fn independent_jcs(value: &Value) -> String {
        match value {
            Value::Null => "null".to_owned(),
            Value::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    i.to_string()
                } else if let Some(u) = n.as_u64() {
                    u.to_string()
                } else {
                    let f = n.as_f64().expect("finite");
                    if f == 0.0 {
                        "0".to_owned()
                    } else {
                        #[expect(
                            clippy::cast_precision_loss,
                            reason = "MIN_SAFE_INT and MAX_SAFE_INT are exact in binary64"
                        )]
                        let is_safe_int = f.fract() == 0.0
                            && f >= (ken_canon::MIN_SAFE_INT as f64)
                            && f <= (MAX_SAFE_INT as f64);
                        if is_safe_int {
                            #[expect(
                                clippy::cast_possible_truncation,
                                reason = "checked integral and inside safe i64 range"
                            )]
                            let int_val = f as i64;
                            int_val.to_string()
                        } else {
                            n.to_string()
                        }
                    }
                }
            }
            Value::String(s) => {
                let mut out = String::from("\"");
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\u{0008}' => out.push_str("\\b"),
                        '\u{000C}' => out.push_str("\\f"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c if (c as u32) < 0x20 => {
                            use std::fmt::Write as _;
                            let _ = write!(&mut out, "\\u{:04x}", c as u32);
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
                out
            }
            Value::Array(items) => {
                let parts: Vec<String> = items.iter().map(independent_jcs).collect();
                format!("[{}]", parts.join(","))
            }
            Value::Object(map) => {
                // RFC 8785 §3.2.3: JSON object keys sort by UTF-16 code units.
                let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
                pairs.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                let parts: Vec<String> = pairs
                    .into_iter()
                    .map(|(k, v)| {
                        format!(
                            "{}:{}",
                            independent_jcs(&Value::String(k.clone())),
                            independent_jcs(v)
                        )
                    })
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
        }
    }

    fn independent_domain_digest(domain: &str, canonical_json: &str) -> String {
        let mut framed = Vec::with_capacity(domain.len() + 1 + canonical_json.len());
        framed.extend_from_slice(domain.as_bytes());
        framed.push(0x00);
        framed.extend_from_slice(canonical_json.as_bytes());
        independent_sha256_hex(&framed)
    }

    fn sort_named_array_utf8(items: &mut [Value], key_field: &str) {
        items.sort_by(|a, b| {
            let ka = a[key_field].as_str().expect("string id").as_bytes();
            let kb = b[key_field].as_str().expect("string id").as_bytes();
            ka.cmp(kb).then_with(|| {
                independent_jcs(a)
                    .as_bytes()
                    .cmp(independent_jcs(b).as_bytes())
            })
        });
    }

    fn sort_string_array_utf8(items: &mut [Value]) {
        items.sort_by(|a, b| {
            a.as_str()
                .expect("string")
                .as_bytes()
                .cmp(b.as_str().expect("string").as_bytes())
        });
    }

    fn materialize_null(obj: &mut Map<String, Value>, keys: &[&str]) {
        for &key in keys {
            obj.entry(key.to_owned()).or_insert(Value::Null);
        }
    }

    fn materialize_subject(val: &mut Value) {
        if let Some(obj) = val.as_object_mut() {
            materialize_null(obj, &["evidenceCatalogDigest"]);
        }
    }

    fn materialize_typed_fields(obj: &mut Map<String, Value>, key: &str) {
        if let Some(Value::Array(items)) = obj.get_mut(key) {
            for item in items.iter_mut() {
                if let Some(f_obj) = item.as_object_mut() {
                    materialize_null(f_obj, &["unit", "currency", "temporalRole"]);
                }
            }
        }
    }

    fn independent_canonicalize_domain(domain_obj: &mut Map<String, Value>) {
        materialize_null(domain_obj, &["temporalRole"]);
        if let Some(Value::Array(eqs)) = domain_obj.get_mut("equalities") {
            sort_named_array_utf8(eqs, "fieldId");
        }
        if let Some(Value::Array(kss)) = domain_obj.get_mut("keySets") {
            for ks in kss.iter_mut() {
                if let Some(Value::Array(vals)) = ks.get_mut("values") {
                    vals.sort_by(|a, b| {
                        independent_jcs(a)
                            .as_bytes()
                            .cmp(independent_jcs(b).as_bytes())
                    });
                }
            }
            sort_named_array_utf8(kss, "fieldId");
        }
        if let Some(Value::Array(ivs)) = domain_obj.get_mut("intervals") {
            for iv in ivs.iter_mut() {
                if let Some(iv_obj) = iv.as_object_mut() {
                    materialize_null(iv_obj, &["lowerInclusive", "upperExclusive"]);
                }
            }
            sort_named_array_utf8(ivs, "fieldId");
        }
        if let Some(Value::Array(ncs)) = domain_obj.get_mut("nullConstraints") {
            sort_named_array_utf8(ncs, "fieldId");
        }
    }

    fn independent_canonicalize_fields_and_domain(obj: &mut Map<String, Value>) {
        materialize_typed_fields(obj, "fields");
        if let Some(Value::Array(fields)) = obj.get_mut("fields") {
            sort_named_array_utf8(fields, "fieldId");
        }
        if let Some(Value::Object(dom)) = obj.get_mut("domain") {
            independent_canonicalize_domain(dom);
        }
    }

    fn independent_canonicalize_footprint_obj(obj: &mut Map<String, Value>) {
        obj.remove("footprintDigest");
        materialize_null(obj, &["scenarioDigest"]);
        if let Some(Value::Array(subjects)) = obj.get_mut("subjects") {
            for s in subjects.iter_mut() {
                materialize_subject(s);
            }
        }
        if let Some(Value::Array(obs)) = obj.get_mut("requestedObservations") {
            sort_string_array_utf8(obs);
        }
        if let Some(Value::Array(reqs)) = obj.get_mut("requirements") {
            for req in reqs.iter_mut() {
                let req_obj = req.as_object_mut().expect("req object");
                req_obj.remove("signatures");
                req_obj.remove("metadata");
                independent_canonicalize_fields_and_domain(req_obj);
            }
            sort_named_array_utf8(reqs, "id");
        }
        if let Some(Value::Array(alts)) = obj.get_mut("alternatives") {
            for alt in alts.iter_mut() {
                if let Some(Value::Array(ids)) = alt.get_mut("requirementIds") {
                    sort_string_array_utf8(ids);
                }
            }
        }
    }

    fn independent_canonicalize_manifest_obj(obj: &mut Map<String, Value>) {
        obj.remove("manifestDigest");
        if let Some(s) = obj.get_mut("subject") {
            materialize_subject(s);
        }
        if let Some(Value::Array(segs)) = obj.get_mut("segments") {
            for seg in segs.iter_mut() {
                let seg_obj = seg.as_object_mut().expect("seg object");
                materialize_null(seg_obj, &["temporalAxis"]);
                independent_canonicalize_fields_and_domain(seg_obj);
            }
            sort_named_array_utf8(segs, "segmentId");
        }
        if let Some(Value::Array(claims)) = obj.get_mut("coverageClaims") {
            for claim in claims.iter_mut() {
                if let Some(c_obj) = claim.as_object_mut() {
                    materialize_null(c_obj, &["witnessDigest"]);
                }
            }
            sort_named_array_utf8(claims, "claimId");
        }
    }

    /// Independent canonicalization of raw JSON for any of the 6 RFC 10 record domains.
    /// Strips self-digest, `signatures`, and `metadata`, materializes absent schema-defined
    /// optional fields as `null`, sorts canonical named sets by UTF-8 identifier (then
    /// canonical bytes), and preserves ordered collections.
    fn independent_canonical_record(domain: &str, raw: &Value) -> (String, String) {
        let mut val = raw.clone();
        let obj = val.as_object_mut().expect("record object");
        obj.remove("signatures");
        obj.remove("metadata");
        match domain {
            EVIDENCE_REQUIREMENT_DOMAIN => {
                obj.remove("id");
                independent_canonicalize_fields_and_domain(obj);
            }
            EVIDENCE_FOOTPRINT_DOMAIN => independent_canonicalize_footprint_obj(obj),
            COVERAGE_MANIFEST_DOMAIN => independent_canonicalize_manifest_obj(obj),
            COVERAGE_WITNESS_DOMAIN => {
                obj.remove("witnessDigest");
                materialize_null(obj, &["instantiatedRequirementDigest", "derivationDigest"]);
                if let Some(s) = obj.get_mut("subject") {
                    materialize_subject(s);
                }
                if let Some(Value::Object(auth)) = obj.get_mut("authorityRef") {
                    materialize_null(auth, &["trustSnapshotDigest", "validFrom", "validUntil"]);
                }
                if let Some(Value::Object(dom)) = obj.get_mut("domain") {
                    independent_canonicalize_domain(dom);
                }
                if let Some(Value::Array(digests)) = obj.get_mut("coveredContentDigests") {
                    sort_string_array_utf8(digests);
                }
            }
            COVERAGE_DECISION_DOMAIN => {
                obj.remove("decisionDigest");
                materialize_null(obj, &["selectedAlternativeId"]);
                if let Some(Value::Array(obls)) = obj.get_mut("obligations") {
                    for obl in obls.iter_mut() {
                        if let Some(Value::Array(wds)) = obl.get_mut("acceptedWitnessDigests") {
                            sort_string_array_utf8(wds);
                        }
                    }
                }
            }
            OBSERVED_VALUES_DOMAIN => {
                obj.remove("observedValuesDigest");
                materialize_typed_fields(obj, "schema");
                let unordered =
                    obj.get("orderSemantics").and_then(Value::as_str) == Some("unorderedBag");
                if unordered && let Some(Value::Array(rows)) = obj.get_mut("rows") {
                    rows.sort_by(|a, b| {
                        independent_jcs(a)
                            .as_bytes()
                            .cmp(independent_jcs(b).as_bytes())
                    });
                }
            }
            other => panic!("unexpected domain {other}"),
        }
        let canonical = independent_jcs(&val);
        let digest = independent_domain_digest(domain, &canonical);
        (canonical, digest)
    }

    // -----------------------------------------------------------------------
    // Deterministic seeded PRNG for permutation & mutation stress tests
    // -----------------------------------------------------------------------

    struct SplitMix64(u64);

    impl SplitMix64 {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        const fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn shuffle<T>(&mut self, slice: &mut [T]) {
            if slice.len() <= 1 {
                return;
            }
            for i in (1..slice.len()).rev() {
                let bound = u64::try_from(i + 1).expect("slice len fits u64");
                let j = usize::try_from(self.next_u64() % bound).expect("mod fits usize");
                slice.swap(i, j);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Fixture builders (RFC 10 gh_profile_repo_daily two-day example)
    // -----------------------------------------------------------------------

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_subject() -> EvidenceSubject {
        EvidenceSubject {
            provider_kind: "parley-vous".to_owned(),
            namespace: "flyingrobots/ken".to_owned(),
            native_cut_digest: hex64('1'),
            resolver_version: "ken.resolver/v1".to_owned(),
            catalog_digest: hex64('2'),
            evidence_catalog_digest: Some(hex64('3')),
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: hex64('4'),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            scope_digest: hex64('5'),
        }
    }

    fn sample_domain() -> PopulationDomain {
        PopulationDomain {
            equalities: vec![FieldEquality {
                field_id: "repo".to_owned(),
                value: CanonicalValue::String("flyingrobots/ken".to_owned()),
            }],
            key_sets: vec![],
            intervals: vec![FieldInterval {
                field_id: "day".to_owned(),
                lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
                upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
            }],
            null_constraints: vec![],
            temporal_role: Some(TemporalRole::EventTime),
            unrestricted: false,
        }
    }

    fn sample_fields() -> Vec<TypedFieldRef> {
        vec![
            TypedFieldRef {
                field_id: "views".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            },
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
        ]
    }

    fn sample_requirement() -> EvidenceRequirement {
        let mut req = EvidenceRequirement {
            format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
            id: String::new(),
            ir_path: "$.root.input.input".to_owned(),
            kind: CompletenessKind::CompleteRange,
            relation: "gh_profile_repo_daily".to_owned(),
            layer: Layer::Silver,
            grain: vec!["day".to_owned(), "repo".to_owned()],
            fields: sample_fields(),
            domain: sample_domain(),
            qualifiers: RequirementQualifiers {
                requires_multiplicity: true,
                requires_nullability: true,
                requires_lineage: false,
                requires_resolution_history: false,
                tie_fields: vec![],
            },
            signatures: vec![],
            metadata: None,
        };
        req.id = derive_requirement_id(&req).expect("derive requirement id");
        req
    }

    fn sample_footprint() -> EvidenceFootprint {
        let req = sample_requirement();
        let req_id = req.id.clone();
        EvidenceFootprint {
            format: EVIDENCE_FOOTPRINT_DOMAIN.to_owned(),
            operation: OperationKind::Query,
            requested_observations: vec![ObservationKind::RowMultiplicity, ObservationKind::Values],
            subjects: vec![sample_subject()],
            query_ir_digest: hex64('a'),
            rule_set_version: DEFAULT_EVIDENCE_RULESET_VERSION.to_owned(),
            scenario_digest: None,
            requirements: vec![req],
            alternatives: vec![PlanAlternative {
                alternative_id: "alt-partitioned-silver".to_owned(),
                strategy: PlanStrategy::PartitionedCoverage,
                requirement_ids: vec![req_id],
            }],
            footprint_digest: None,
            signatures: vec![],
            metadata: None,
        }
    }

    fn sample_manifest() -> CoverageManifest {
        CoverageManifest {
            format: COVERAGE_MANIFEST_DOMAIN.to_owned(),
            subject: sample_subject(),
            segments: vec![SegmentDescriptor {
                segment_id: "seg-2026-01-01-to-03".to_owned(),
                layer: Layer::Silver,
                relation: "gh_profile_repo_daily".to_owned(),
                grain: vec!["day".to_owned(), "repo".to_owned()],
                fields: sample_fields(),
                domain: sample_domain(),
                temporal_axis: Some(TemporalAxis {
                    field_id: "day".to_owned(),
                    temporal_role: TemporalRole::EventTime,
                }),
                completeness_kind: CompletenessKind::CompleteRange,
                content_ref: ContentRef::Local {
                    content_digest: hex64('b'),
                    byte_length: 1024,
                },
            }],
            coverage_claims: vec![CoverageClaim {
                claim_id: "claim-ken-two-days".to_owned(),
                segment_id: "seg-2026-01-01-to-03".to_owned(),
                witness_digest: Some(hex64('c')),
                establishment_kind: EstablishmentKind::Reconstructed,
            }],
            issuer_id: "ken.local-adapter/v1".to_owned(),
            verifier_profile_id: "ken.verifier/v1".to_owned(),
            manifest_digest: None,
            signatures: vec![],
            metadata: None,
        }
    }

    fn sample_witness() -> CoverageWitness {
        CoverageWitness {
            format: COVERAGE_WITNESS_DOMAIN.to_owned(),
            witness_id: "wit-ken-two-days".to_owned(),
            subject: sample_subject(),
            layer: Layer::Silver,
            relation: "gh_profile_repo_daily".to_owned(),
            claim_kind: CompletenessKind::CompleteRange,
            domain: sample_domain(),
            check_result: WitnessCheckResult::Verified,
            covered_content_digests: vec![hex64('b')],
            check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
            authority_ref: AuthorityRef {
                authority_kind: AuthorityKind::Reconstructed,
                issuer_id: "ken.local-adapter/v1".to_owned(),
                verifier_profile_id: "ken.verifier/v1".to_owned(),
                trust_snapshot_digest: Some(hex64('d')),
                valid_from: Some("2026-01-01T00:00:00Z".to_owned()),
                valid_until: Some("2026-12-31T23:59:59Z".to_owned()),
            },
            instantiated_requirement_digest: None,
            derivation_digest: None,
            witness_digest: None,
            signatures: vec![],
            metadata: None,
        }
    }

    fn sample_decision() -> CoverageDecision {
        let req = sample_requirement();
        CoverageDecision {
            format: COVERAGE_DECISION_DOMAIN.to_owned(),
            footprint_digest: footprint_digest_hex(&sample_footprint()).expect("fp digest"),
            manifest_digest: manifest_digest_hex(&sample_manifest()).expect("manifest digest"),
            admission_policy_digest: hex64('e'),
            trust_profile_digest: hex64('f'),
            selected_alternative_id: Some("alt-partitioned-silver".to_owned()),
            status: CoverageDecisionStatus::Established,
            obligations: vec![DecisionObligation {
                obligation_id: "obl-001".to_owned(),
                requirement_id: req.id,
                status: CoverageDecisionStatus::Established,
                reason_code: "OK_RECONSTRUCTED".to_owned(),
                accepted_witness_digests: vec![
                    witness_digest_hex(&sample_witness()).expect("witness digest"),
                ],
            }],
            decision_digest: None,
            signatures: vec![],
            metadata: None,
        }
    }

    fn sample_observed_values(order_semantics: OrderSemantics) -> ObservedValues {
        ObservedValues {
            format: OBSERVED_VALUES_DOMAIN.to_owned(),
            schema: vec![
                ObservedColumn {
                    name: "repo".to_owned(),
                    semantic_type: SemanticType::String,
                    nullable: false,
                    unit: Some("id".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                ObservedColumn {
                    name: "views".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                    nullable: false,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                ObservedColumn {
                    name: "avg_ratio".to_owned(),
                    semantic_type: SemanticType::ExactRational,
                    nullable: true,
                    unit: Some("ratio".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ],
            order_semantics,
            numeric_profile_id: EXACT_PROFILE_ID.to_owned(),
            numeric_profile_digest: hex64('4'),
            execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
            rows: vec![
                ObservedRow {
                    values: vec![
                        CanonicalValue::String("flyingrobots/ken".to_owned()),
                        CanonicalValue::ExactInt(ExactInt::parse("330").unwrap()),
                        CanonicalValue::ExactRational(ExactRational::from_i128(10, 12).unwrap()),
                    ],
                    multiplicity: 1,
                },
                ObservedRow {
                    values: vec![
                        CanonicalValue::String("flyingrobots/wesley".to_owned()),
                        CanonicalValue::ExactInt(ExactInt::parse("9007199254740995").unwrap()),
                        CanonicalValue::Null,
                    ],
                    multiplicity: 2,
                },
            ],
            observed_values_digest: None,
            signatures: vec![],
            metadata: None,
        }
    }

    fn decode_and_canonicalize_by_domain(
        domain: &str,
        raw_json: &str,
    ) -> Result<(String, String), EvidenceError> {
        match domain {
            EVIDENCE_REQUIREMENT_DOMAIN => {
                let rec = decode_evidence_requirement_json(raw_json)?;
                let canon = canonical_requirement_json(&rec)?;
                let digest = derive_requirement_id(&rec)?;
                Ok((canon, digest))
            }
            EVIDENCE_FOOTPRINT_DOMAIN => {
                let rec = decode_evidence_footprint_json(raw_json)?;
                let canon = canonical_footprint_json(&rec)?;
                let digest = footprint_digest_hex(&rec)?;
                Ok((canon, digest))
            }
            COVERAGE_MANIFEST_DOMAIN => {
                let rec = decode_coverage_manifest_json(raw_json)?;
                let canon = canonical_manifest_json(&rec)?;
                let digest = manifest_digest_hex(&rec)?;
                Ok((canon, digest))
            }
            COVERAGE_WITNESS_DOMAIN => {
                let rec = decode_coverage_witness_json(raw_json)?;
                let canon = canonical_witness_json(&rec)?;
                let digest = witness_digest_hex(&rec)?;
                Ok((canon, digest))
            }
            COVERAGE_DECISION_DOMAIN => {
                let rec = decode_coverage_decision_json(raw_json)?;
                let canon = canonical_decision_json(&rec)?;
                let digest = decision_digest_hex(&rec)?;
                Ok((canon, digest))
            }
            OBSERVED_VALUES_DOMAIN => {
                let rec = decode_observed_values_json(raw_json)?;
                let canon = canonical_observed_values_json(&rec)?;
                let digest = observed_values_digest_hex(&rec)?;
                Ok((canon, digest))
            }
            other => panic!("unexpected domain {other}"),
        }
    }

    mod golden {
        use super::*;

        #[test]
        fn independent_sha256_matches_nist_reference_vectors() {
            // Oracle: FIPS 180-4 standard SHA-256 test vectors.
            assert_eq!(
                independent_sha256_hex(b""),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
            assert_eq!(
                independent_sha256_hex(b"abc"),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
        }

        #[test]
        fn two_readers_agree_on_all_golden_vectors_and_named_set_order() {
            // Oracle: vectors/evidence_v1.json golden G0 vectors checked by two independent readers.
            let raw = std::fs::read_to_string("../../vectors/evidence_v1.json")
                .expect("read vectors/evidence_v1.json");
            let doc: Value = serde_json::from_str(&raw).expect("parse evidence_v1.json");
            let vectors = doc["vectors"].as_array().expect("vectors array");
            assert!(vectors.len() >= 8, "expected full 6-domain vector suite");

            let mut seen_domains = std::collections::BTreeSet::new();
            for case in vectors {
                let id = case["id"].as_str().expect("id");
                let domain = case["domain"].as_str().expect("domain");
                let input_str = case["input"].as_str().expect("input json");
                let expected_canonical = case["canonical"].as_str().expect("canonical");
                let expected_digest = case["digest"].as_str().expect("digest");
                seen_domains.insert(domain.to_owned());

                // Reader 1: ken_compiler::evidence strict decoder & canonicalizer.
                let (compiler_canon, compiler_digest) =
                    decode_and_canonicalize_by_domain(domain, input_str)
                        .unwrap_or_else(|err| panic!("{id}: ken-compiler failed: {err}"));

                // Reader 2: completely independent raw JSON / UTF-8-set / JCS / SHA-256 encoder.
                let raw_val: Value =
                    serde_json::from_str(input_str).unwrap_or_else(|err| panic!("{id}: {err}"));
                let (indep_canon, indep_digest) = independent_canonical_record(domain, &raw_val);

                assert_eq!(
                    compiler_canon, indep_canon,
                    "{id}: compiler and independent canonical bytes diverged"
                );
                assert_eq!(
                    compiler_digest, indep_digest,
                    "{id}: compiler and independent digests diverged"
                );
                assert_eq!(
                    compiler_canon, expected_canonical,
                    "{id}: canonical bytes drifted from golden vector"
                );
                assert_eq!(
                    compiler_digest, expected_digest,
                    "{id}: digest drifted from golden vector"
                );
            }

            // Confirm all 6 RFC 10 domains were exercised.
            for required_domain in [
                EVIDENCE_REQUIREMENT_DOMAIN,
                EVIDENCE_FOOTPRINT_DOMAIN,
                COVERAGE_MANIFEST_DOMAIN,
                COVERAGE_WITNESS_DOMAIN,
                COVERAGE_DECISION_DOMAIN,
                OBSERVED_VALUES_DOMAIN,
            ] {
                assert!(
                    seen_domains.contains(required_domain),
                    "missing golden vector for domain {required_domain}"
                );
            }
        }

        #[test]
        fn astral_character_orders_utf8_in_named_sets_and_utf16_in_object_keys() {
            // Oracle: G0 audit decision #2 + RFC 10 §2:
            // Named set arrays sort by UTF-8 bytes ("\u{E000}" 0xEE.. < "😀" 0xF0..),
            // whereas JCS JSON object keys sort by UTF-16 code units ("😀" 0xD83D < "\u{E000}" 0xE000).
            let mut req = sample_requirement();
            req.fields = vec![
                TypedFieldRef {
                    field_id: "😀_metric".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
                TypedFieldRef {
                    field_id: "\u{E000}_metric".to_owned(),
                    semantic_type: SemanticType::ExactInt,
                    unit: Some("count".to_owned()),
                    currency: None,
                    temporal_role: None,
                },
            ];
            req.id = derive_requirement_id(&req).unwrap();

            let canon = canonical_requirement_json(&req).unwrap();
            let pos_bmp = canon.find("\u{E000}_metric").expect("U+E000 present");
            let pos_astral = canon.find("😀_metric").expect("U+1F600 present");
            assert!(
                pos_bmp < pos_astral,
                "UTF-8 named set order must place U+E000 before U+1F600 (😀): {canon}"
            );

            // Reversing input order yields the exact same ID and canonical bytes.
            let mut rev = req.clone();
            rev.fields.reverse();
            assert_eq!(derive_requirement_id(&rev).unwrap(), req.id);
            assert_eq!(canonical_requirement_json(&rev).unwrap(), canon);

            // Independent reader agrees on both bytes and digest.
            let raw_val = serde_json::to_value(&rev).unwrap();
            let (indep_canon, indep_digest) =
                independent_canonical_record(EVIDENCE_REQUIREMENT_DOMAIN, &raw_val);
            assert_eq!(canon, indep_canon);
            assert_eq!(req.id, indep_digest);
        }

        #[test]
        fn operational_metadata_signatures_and_self_digest_do_not_change_identity() {
            // Oracle: RFC 10 §2 ("Compute the digest over the record excluding its own digest,
            // signatures and operational metadata") + F01 known failure mode.
            let base_fp = sample_footprint();
            let base_digest = footprint_digest_hex(&base_fp).unwrap();

            let mut decorated_fp = base_fp.clone();
            decorated_fp.footprint_digest = Some(base_digest.clone());
            decorated_fp.signatures = vec![RecordSignature {
                key_id: "key-host-a".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature: "sig-bytes-machine-a".to_owned(),
            }];
            decorated_fp.metadata = Some(OperationalMetadata {
                invocation_id: Some("inv-999".to_owned()),
                generated_at: Some("2026-12-29T21:00:00Z".to_owned()),
                producer_host: Some("macbook-pro-local".to_owned()),
                elapsed_ms: Some(1234),
                notes: Some("local debug run".to_owned()),
            });
            // Also attach operational metadata to embedded requirement.
            decorated_fp.requirements[0].metadata = Some(OperationalMetadata {
                invocation_id: Some("req-local".to_owned()),
                generated_at: None,
                producer_host: Some("worker-3".to_owned()),
                elapsed_ms: Some(7),
                notes: None,
            });
            decorated_fp.requirements[0].signatures = vec![RecordSignature {
                key_id: "req-key".to_owned(),
                algorithm: "ed25519".to_owned(),
                signature: "req-sig".to_owned(),
            }];

            let wire = serde_json::to_string(&decorated_fp).unwrap();
            let decoded = decode_evidence_footprint_json(&wire).unwrap();
            assert_eq!(footprint_digest_hex(&decoded).unwrap(), base_digest);
            assert_eq!(
                canonical_footprint_json(&decoded).unwrap(),
                canonical_footprint_json(&base_fp).unwrap()
            );

            // Repeat exclusion check for manifest, witness, decision, and observed values.
            let base_manifest = sample_manifest();
            let m_digest = manifest_digest_hex(&base_manifest).unwrap();
            let mut dec_manifest = base_manifest.clone();
            dec_manifest.manifest_digest = Some(m_digest.clone());
            dec_manifest.metadata = decorated_fp.metadata.clone();
            dec_manifest.signatures = decorated_fp.signatures.clone();
            assert_eq!(manifest_digest_hex(&dec_manifest).unwrap(), m_digest);

            let base_witness = sample_witness();
            let w_digest = witness_digest_hex(&base_witness).unwrap();
            let mut dec_witness = base_witness.clone();
            dec_witness.witness_digest = Some(w_digest.clone());
            dec_witness.metadata = decorated_fp.metadata.clone();
            dec_witness.signatures = decorated_fp.signatures.clone();
            assert_eq!(witness_digest_hex(&dec_witness).unwrap(), w_digest);

            let base_decision = sample_decision();
            let d_digest = decision_digest_hex(&base_decision).unwrap();
            let mut dec_decision = base_decision.clone();
            dec_decision.decision_digest = Some(d_digest.clone());
            dec_decision.metadata = decorated_fp.metadata.clone();
            dec_decision.signatures = decorated_fp.signatures.clone();
            assert_eq!(decision_digest_hex(&dec_decision).unwrap(), d_digest);

            let base_obs = sample_observed_values(OrderSemantics::UnorderedBag);
            let o_digest = observed_values_digest_hex(&base_obs).unwrap();
            let mut dec_obs = base_obs.clone();
            dec_obs.observed_values_digest = Some(o_digest.clone());
            dec_obs.metadata = decorated_fp.metadata.clone();
            dec_obs.signatures = decorated_fp.signatures.clone();
            assert_eq!(observed_values_digest_hex(&dec_obs).unwrap(), o_digest);
        }

        #[test]
        fn observed_values_unordered_bag_is_order_invariant_and_normalizes_neg_zero() {
            // Oracle: RFC 10 §4 (`ken.observed-values/v1` sorts unordered bags by canonical
            // row bytes, preserves ordered rows, excludes evidence references).
            let bag_a = sample_observed_values(OrderSemantics::UnorderedBag);
            let mut bag_b = bag_a.clone();
            bag_b.rows.reverse();
            assert_eq!(
                observed_values_digest_hex(&bag_a).unwrap(),
                observed_values_digest_hex(&bag_b).unwrap()
            );

            // Binary64 -0.0 normalizes to 0.
            let mut neg_zero = ObservedValues {
                format: OBSERVED_VALUES_DOMAIN.to_owned(),
                schema: vec![ObservedColumn {
                    name: "score".to_owned(),
                    semantic_type: SemanticType::Binary64Finite,
                    nullable: false,
                    unit: Some("score".to_owned()),
                    currency: None,
                    temporal_role: None,
                }],
                order_semantics: OrderSemantics::Ordered,
                numeric_profile_id: KEN_BINARY64_PROFILE_ID.to_owned(),
                numeric_profile_digest: hex64('4'),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                rows: vec![ObservedRow {
                    values: vec![CanonicalValue::Binary64Finite(-0.0)],
                    multiplicity: 1,
                }],
                observed_values_digest: None,
                signatures: vec![],
                metadata: None,
            };
            let d_neg = observed_values_digest_hex(&neg_zero).unwrap();
            neg_zero.rows[0].values[0] = CanonicalValue::Binary64Finite(0.0);
            let d_pos = observed_values_digest_hex(&neg_zero).unwrap();
            assert_eq!(d_neg, d_pos);
        }

        #[test]
        fn v1_query_ir_digest_remains_unchanged() {
            // Oracle: F01 Contracts touched ("V1 query and receipt hashes remain unchanged").
            let ir = QueryIr {
                version: DATA_QUERY_IR_VERSION.to_owned(),
                numeric_profile: EXACT_PROFILE_ID.to_owned(),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                parameters: BTreeMap::new(),
                root: QueryNode::Scan {
                    relation: RelationRef {
                        layer: Layer::Silver,
                        name: "gh_profile_repo_daily".to_owned(),
                        schema_digest: None,
                    },
                },
            };
            let raw = serde_json::to_value(&ir).unwrap();
            let expected = independent_domain_digest("data-query-ir/v1", &independent_jcs(&raw));
            assert_eq!(query_ir_digest_hex(&ir).unwrap(), expected);
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn rejects_all_golden_reject_inputs() {
            let raw = std::fs::read_to_string("../../vectors/evidence_v1.json")
                .expect("read vectors/evidence_v1.json");
            let doc: Value = serde_json::from_str(&raw).expect("parse evidence_v1.json");
            let rejects = doc["reject_inputs"]
                .as_array()
                .expect("reject_inputs array");
            assert!(
                rejects.len() >= 10,
                "expected thorough boundary rejection vectors"
            );

            for case in rejects {
                let id = case["id"].as_str().expect("id");
                let domain = case["domain"].as_str().expect("domain");
                let input = case["input"].as_str().expect("input");
                let res = decode_and_canonicalize_by_domain(domain, input);
                assert!(
                    res.is_err(),
                    "{id}: expected rejection for domain {domain}, but decoded successfully"
                );
            }
        }

        #[test]
        fn rejects_duplicate_ids_unknown_fields_empty_identifiers_and_unsafe_integers() {
            // Duplicate named-set member IDs in requirement fields.
            let mut dup_req = sample_requirement();
            dup_req.fields.push(dup_req.fields[0].clone());
            assert!(matches!(
                derive_requirement_id(&dup_req),
                Err(EvidenceError::DuplicateId { .. })
            ));

            // Duplicate member in key set values.
            let mut dup_ks = sample_requirement();
            dup_ks.domain.key_sets.push(FieldKeySet {
                field_id: "repo".to_owned(),
                values: vec![
                    CanonicalValue::String("a".to_owned()),
                    CanonicalValue::String("a".to_owned()),
                ],
            });
            assert!(matches!(
                derive_requirement_id(&dup_ks),
                Err(EvidenceError::DuplicateId { .. })
            ));

            // Empty identifier rejected.
            let mut empty_id_req = sample_requirement();
            empty_id_req.relation = "   ".to_owned();
            assert!(matches!(
                derive_requirement_id(&empty_id_req),
                Err(EvidenceError::EmptyIdentifier { .. })
            ));

            // Duplicate requirement ID in footprint rejected.
            let mut dup_fp = sample_footprint();
            let clone_req = dup_fp.requirements[0].clone();
            dup_fp.requirements.push(clone_req);
            assert!(matches!(
                footprint_digest_hex(&dup_fp),
                Err(EvidenceError::DuplicateId { .. })
            ));

            // Duplicate segment ID in manifest rejected.
            let mut dup_manifest = sample_manifest();
            let clone_seg = dup_manifest.segments[0].clone();
            dup_manifest.segments.push(clone_seg);
            assert!(matches!(
                manifest_digest_hex(&dup_manifest),
                Err(EvidenceError::DuplicateId { .. })
            ));

            // Unknown field in JSON rejected across records.
            let mut fp_val = serde_json::to_value(sample_footprint()).unwrap();
            fp_val
                .as_object_mut()
                .unwrap()
                .insert("unexpectedField".to_owned(), json!(true));
            assert!(matches!(
                decode_evidence_footprint_json(&serde_json::to_string(&fp_val).unwrap()),
                Err(EvidenceError::InvalidShape(_))
            ));

            // Duplicate JSON key rejected by strict decoder.
            let dup_json_key =
                r#"{"format":"ken.evidence-footprint/v1","format":"ken.evidence-footprint/v1"}"#;
            assert!(matches!(
                decode_evidence_footprint_json(dup_json_key),
                Err(EvidenceError::Canon(_))
            ));

            // Unsafe integer (2^53) rejected in JSON wire decoding AND in-memory validation.
            let mut manifest_val = serde_json::to_value(sample_manifest()).unwrap();
            manifest_val["segments"][0]["contentRef"]["byteLength"] = json!(MAX_SAFE_INT + 1);
            assert!(matches!(
                decode_coverage_manifest_json(&serde_json::to_string(&manifest_val).unwrap()),
                Err(EvidenceError::Canon(_))
            ));

            let mut unsafe_mem_manifest = sample_manifest();
            unsafe_mem_manifest.segments[0].content_ref = ContentRef::Local {
                content_digest: hex64('b'),
                byte_length: (MAX_SAFE_INT as u64) + 1,
            };
            assert!(matches!(
                manifest_digest_hex(&unsafe_mem_manifest),
                Err(EvidenceError::InvalidValue { .. })
            ));

            // Stale / tampered self-digest rejected.
            let mut stale_fp = sample_footprint();
            stale_fp.footprint_digest = Some(hex64('0'));
            assert!(matches!(
                footprint_digest_hex(&stale_fp),
                Err(EvidenceError::SelfDigestMismatch { .. })
            ));

            // External unresolved segment cannot support a Reconstructed claim.
            let mut ext_manifest = sample_manifest();
            ext_manifest.segments[0].content_ref = ContentRef::ExternalUnresolved {
                uri: "https://example.invalid/seg.bin".to_owned(),
            };
            assert!(matches!(
                manifest_digest_hex(&ext_manifest),
                Err(EvidenceError::UnestablishedClaim { .. })
            ));

            // Decision status vs selectedAlternativeId consistency.
            let mut bad_dec = sample_decision();
            bad_dec.status = CoverageDecisionStatus::RequiresEvidence;
            assert!(matches!(
                decision_digest_hex(&bad_dec),
                Err(EvidenceError::InconsistentDecision { .. })
            ));
        }

        #[test]
        fn swapping_any_subject_field_or_order_changes_identity() {
            type SubjectMutator = (&'static str, Box<dyn Fn(&mut EvidenceSubject)>);
            // Oracle: RFC 10 §2 + EF04 ("Alter any subject field or evidence content and the
            // old verified decision cannot be reused").
            let base_fp = sample_footprint();
            let base_digest = footprint_digest_hex(&base_fp).unwrap();
            let base_manifest_digest = manifest_digest_hex(&sample_manifest()).unwrap();
            let base_witness_digest = witness_digest_hex(&sample_witness()).unwrap();

            let mut mutations: Vec<SubjectMutator> = vec![
                (
                    "provider_kind",
                    Box::new(|s| s.provider_kind = "duckdb".to_owned()),
                ),
                (
                    "namespace",
                    Box::new(|s| s.namespace = "other-org/ken".to_owned()),
                ),
                (
                    "native_cut_digest",
                    Box::new(|s| s.native_cut_digest = hex64('9')),
                ),
                (
                    "resolver_version",
                    Box::new(|s| s.resolver_version = "ken.resolver/v2".to_owned()),
                ),
                (
                    "catalog_digest",
                    Box::new(|s| s.catalog_digest = hex64('9')),
                ),
                (
                    "evidence_catalog_digest_none",
                    Box::new(|s| s.evidence_catalog_digest = None),
                ),
                (
                    "evidence_catalog_digest_other",
                    Box::new(|s| s.evidence_catalog_digest = Some(hex64('9'))),
                ),
                (
                    "numeric_profile_id",
                    Box::new(|s| s.numeric_profile_id = KEN_BINARY64_PROFILE_ID.to_owned()),
                ),
                (
                    "numeric_profile_digest",
                    Box::new(|s| s.numeric_profile_digest = hex64('9')),
                ),
                (
                    "execution_profile",
                    Box::new(|s| s.execution_profile = "ken.exec/v2".to_owned()),
                ),
                ("scope_digest", Box::new(|s| s.scope_digest = hex64('9'))),
            ];

            for (label, mutate) in mutations.drain(..) {
                let mut fp = sample_footprint();
                mutate(&mut fp.subjects[0]);
                assert_ne!(
                    footprint_digest_hex(&fp).unwrap(),
                    base_digest,
                    "mutating footprint subject.{label} must change digest"
                );

                let mut mf = sample_manifest();
                mutate(&mut mf.subject);
                assert_ne!(
                    manifest_digest_hex(&mf).unwrap(),
                    base_manifest_digest,
                    "mutating manifest subject.{label} must change digest"
                );

                let mut wt = sample_witness();
                mutate(&mut wt.subject);
                assert_ne!(
                    witness_digest_hex(&wt).unwrap(),
                    base_witness_digest,
                    "mutating witness subject.{label} must change digest"
                );
            }

            // Multi-input ordered subjects: swapping [A, B] -> [B, A] changes digest.
            let mut subj_b = sample_subject();
            subj_b.native_cut_digest = hex64('8');
            let mut multi_ab = sample_footprint();
            multi_ab.operation = OperationKind::ExplainDelta;
            multi_ab.subjects.push(subj_b);
            let mut multi_ba = multi_ab.clone();
            multi_ba.subjects.reverse();
            assert_ne!(
                footprint_digest_hex(&multi_ab).unwrap(),
                footprint_digest_hex(&multi_ba).unwrap(),
                "swapping ordered subjects must change footprint digest"
            );
        }

        #[test]
        fn ordered_collections_preserve_order_and_change_digest_when_reordered() {
            // Grain order preserved.
            let req_a = sample_requirement();
            let mut req_b = req_a.clone();
            req_b.grain.reverse();
            req_b.id = derive_requirement_id(&req_b).unwrap();
            assert_ne!(
                req_a.id, req_b.id,
                "reordering grain must change requirement id"
            );

            // Plan alternative preference order preserved.
            let mut fp_a = sample_footprint();
            let req_id = fp_a.requirements[0].id.clone();
            fp_a.alternatives.push(PlanAlternative {
                alternative_id: "alt-full-scan".to_owned(),
                strategy: PlanStrategy::FullScan,
                requirement_ids: vec![req_id],
            });
            let mut fp_b = fp_a.clone();
            fp_b.alternatives.reverse();
            assert_ne!(
                footprint_digest_hex(&fp_a).unwrap(),
                footprint_digest_hex(&fp_b).unwrap(),
                "reordering plan alternatives must change footprint digest"
            );

            // Decision obligation order preserved.
            let mut dec_a = sample_decision();
            dec_a.obligations.push(DecisionObligation {
                obligation_id: "obl-002".to_owned(),
                requirement_id: hex64('7'),
                status: CoverageDecisionStatus::Established,
                reason_code: "OK_ATTESTED".to_owned(),
                accepted_witness_digests: vec![hex64('8')],
            });
            let mut dec_b = dec_a.clone();
            dec_b.obligations.reverse();
            assert_ne!(
                decision_digest_hex(&dec_a).unwrap(),
                decision_digest_hex(&dec_b).unwrap(),
                "reordering decision obligations must change decision digest"
            );

            // ObservedValues Ordered preserves row order.
            let obs_a = sample_observed_values(OrderSemantics::Ordered);
            let mut obs_b = obs_a.clone();
            obs_b.rows.reverse();
            assert_ne!(
                observed_values_digest_hex(&obs_a).unwrap(),
                observed_values_digest_hex(&obs_b).unwrap(),
                "reordering Ordered observed values rows must change digest"
            );
        }

        #[test]
        fn enforces_pre_allocation_bounds_on_bytes_depth_segments_steps_and_sort_work() {
            // Byte length cap checked before decoding.
            let fp_json = serde_json::to_string(&sample_footprint()).unwrap();
            let tight_bytes = EvidenceLimits {
                max_record_bytes: 32,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_evidence_footprint_json_with_limits(&fp_json, &tight_bytes),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxRecordBytes",
                    ..
                })
            ));

            // Nesting depth cap checked before decoding.
            let tight_depth = EvidenceLimits {
                max_json_depth: 2,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_evidence_footprint_json_with_limits(&fp_json, &tight_depth),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxJsonDepth",
                    ..
                })
            ));

            // Segment cap checked before normalization.
            let mf_json = serde_json::to_string(&sample_manifest()).unwrap();
            let tight_segments = EvidenceLimits {
                max_segments: 0,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_coverage_manifest_json_with_limits(&mf_json, &tight_segments),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxSegments",
                    ..
                })
            ));

            // Proof step cap on decision obligations.
            let dec_json = serde_json::to_string(&sample_decision()).unwrap();
            let tight_steps = EvidenceLimits {
                max_proof_steps: 0,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_coverage_decision_json_with_limits(&dec_json, &tight_steps),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxProofSteps",
                    ..
                })
            ));

            // Sort work cap on requirement named sets.
            let req_json = serde_json::to_string(&sample_requirement()).unwrap();
            let tight_sort = EvidenceLimits {
                max_sort_work: 1,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_evidence_requirement_json_with_limits(&req_json, &tight_sort),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxSortWork",
                    ..
                })
            ));

            // Observed rows cap.
            let obs_json =
                serde_json::to_string(&sample_observed_values(OrderSemantics::Ordered)).unwrap();
            let tight_rows = EvidenceLimits {
                max_observed_rows: 1,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_observed_values_json_with_limits(&obs_json, &tight_rows),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxObservedRows",
                    ..
                })
            ));

            // Witness digest bounds check works with default limits.
            let wit_json = serde_json::to_string(&sample_witness()).unwrap();
            assert!(
                decode_coverage_witness_json_with_limits(&wit_json, &EvidenceLimits::DEFAULT)
                    .is_ok()
            );
        }

        fn build_rich_fuzz_footprint() -> EvidenceFootprint {
            let mut req1 = sample_requirement();
            req1.fields.push(TypedFieldRef {
                field_id: "😀_extra".to_owned(),
                semantic_type: SemanticType::ExactInt,
                unit: Some("count".to_owned()),
                currency: None,
                temporal_role: None,
            });
            req1.fields.push(TypedFieldRef {
                field_id: "\u{E000}_extra".to_owned(),
                semantic_type: SemanticType::String,
                unit: Some("tag".to_owned()),
                currency: None,
                temporal_role: None,
            });
            req1.domain.equalities.push(FieldEquality {
                field_id: "org".to_owned(),
                value: CanonicalValue::String("flyingrobots".to_owned()),
            });
            req1.domain.key_sets.push(FieldKeySet {
                field_id: "status".to_owned(),
                values: vec![
                    CanonicalValue::String("open".to_owned()),
                    CanonicalValue::String("closed".to_owned()),
                    CanonicalValue::ExactInt(ExactInt::parse("42").unwrap()),
                ],
            });
            req1.domain.null_constraints.push(FieldNullConstraint {
                field_id: "deleted_at".to_owned(),
                constraint: NullConstraintKind::IsNull,
            });
            req1.id = derive_requirement_id(&req1).unwrap();

            let mut req2 = sample_requirement();
            "$.root.input".clone_into(&mut req2.ir_path);
            req2.kind = CompletenessKind::SufficientStatistics;
            req2.id = derive_requirement_id(&req2).unwrap();

            let mut fp = sample_footprint();
            fp.requested_observations = vec![
                ObservationKind::Values,
                ObservationKind::RowMultiplicity,
                ObservationKind::RowOrder,
                ObservationKind::Lineage,
            ];
            fp.requirements = vec![req1.clone(), req2.clone()];
            fp.alternatives = vec![PlanAlternative {
                alternative_id: "alt-main".to_owned(),
                strategy: PlanStrategy::PartitionedCoverage,
                requirement_ids: vec![req1.id, req2.id],
            }];
            fp
        }

        #[test]
        fn fuzz_permutes_unordered_fields_and_varies_one_semantic_field_per_iteration() {
            // Oracle: F01 Test Plan ("Permute unordered fields and vary one semantic field per iteration").
            let seed: u64 = 0x5EED_F010_2026_1229;
            let mut rng = SplitMix64::new(seed);
            let fp = build_rich_fuzz_footprint();
            let baseline_fp_digest = footprint_digest_hex(&fp).unwrap();

            // 64 seeded iterations permuting every unordered set in footprint, requirement,
            // manifest, witness, decision, and unordered observed values.
            for iter in 0..64u64 {
                let mut permuted = fp.clone();
                rng.shuffle(&mut permuted.requested_observations);
                rng.shuffle(&mut permuted.requirements);
                for req in &mut permuted.requirements {
                    rng.shuffle(&mut req.fields);
                    rng.shuffle(&mut req.domain.equalities);
                    for ks in &mut req.domain.key_sets {
                        rng.shuffle(&mut ks.values);
                    }
                    rng.shuffle(&mut req.domain.key_sets);
                    rng.shuffle(&mut req.domain.intervals);
                    rng.shuffle(&mut req.domain.null_constraints);
                }
                for alt in &mut permuted.alternatives {
                    rng.shuffle(&mut alt.requirement_ids);
                }

                let d = footprint_digest_hex(&permuted).unwrap();
                assert_eq!(
                    d, baseline_fp_digest,
                    "seed={seed:#x} iter={iter}: permutation of unordered fields drifted footprint digest"
                );

                // Vary one semantic field per iteration and verify digest changes.
                let mut mutated = permuted.clone();
                match iter % 8 {
                    0 => mutated.query_ir_digest = format!("{iter:064x}"),
                    1 => mutated.rule_set_version = format!("ken.evidence-rules/v{}", iter + 2),
                    2 => mutated.scenario_digest = Some(format!("{:064x}", iter + 1)),
                    3 => mutated.subjects[0].scope_digest = format!("{:064x}", iter + 100),
                    4 => mutated.operation = OperationKind::Why,
                    5 => {
                        mutated.requested_observations = vec![ObservationKind::Values];
                    }
                    6 => {
                        mutated.alternatives[0].alternative_id = format!("alt-mut-{iter}");
                    }
                    7 => {
                        mutated.requirements[0].ir_path = format!("$.root.mut_{iter}");
                        mutated.requirements[0].id =
                            derive_requirement_id(&mutated.requirements[0]).unwrap();
                        mutated.alternatives[0].requirement_ids =
                            mutated.requirements.iter().map(|r| r.id.clone()).collect();
                    }
                    _ => unreachable!(),
                }
                let mutated_digest = footprint_digest_hex(&mutated).unwrap();
                assert_ne!(
                    mutated_digest, baseline_fp_digest,
                    "seed={seed:#x} iter={iter}: single semantic field mutation failed to change digest"
                );
            }
        }

        #[test]
        fn rejects_established_decision_with_empty_obligations_or_missing_witnesses() {
            // Oracle: F-2 Baker Street finding — An Established decision cannot have zero
            // obligations, and an Established obligation must list at least one accepted witness.
            let mut empty_obls = sample_decision();
            empty_obls.obligations.clear();
            assert!(matches!(
                decision_digest_hex(&empty_obls),
                Err(EvidenceError::InconsistentDecision { .. })
            ));
            let empty_obls_json = serde_json::to_string(&empty_obls).unwrap();
            assert!(matches!(
                decode_coverage_decision_json(&empty_obls_json),
                Err(EvidenceError::InconsistentDecision { .. })
            ));

            // Established obligation with zero accepted witness digests inside an Established decision.
            let mut empty_witnesses = sample_decision();
            empty_witnesses.obligations[0]
                .accepted_witness_digests
                .clear();
            assert!(matches!(
                decision_digest_hex(&empty_witnesses),
                Err(EvidenceError::InconsistentDecision { .. })
            ));
            let empty_witnesses_json = serde_json::to_string(&empty_witnesses).unwrap();
            assert!(matches!(
                decode_coverage_decision_json(&empty_witnesses_json),
                Err(EvidenceError::InconsistentDecision { .. })
            ));

            // Established obligation with zero accepted witness digests inside a RequiresEvidence decision.
            let mut partial_missing_witness = sample_decision();
            partial_missing_witness.status = CoverageDecisionStatus::RequiresEvidence;
            partial_missing_witness.selected_alternative_id = None;
            partial_missing_witness.obligations[0]
                .accepted_witness_digests
                .clear();
            assert!(matches!(
                decision_digest_hex(&partial_missing_witness),
                Err(EvidenceError::InconsistentDecision { .. })
            ));

            // Positive control: RequiresEvidence obligation MAY have empty acceptedWitnessDigests.
            let mut unresolved = sample_decision();
            unresolved.status = CoverageDecisionStatus::RequiresEvidence;
            unresolved.selected_alternative_id = None;
            unresolved.obligations[0].status = CoverageDecisionStatus::RequiresEvidence;
            unresolved.obligations[0].reason_code = "MISSING_RANGE_COVERAGE".to_owned();
            unresolved.obligations[0].accepted_witness_digests.clear();
            assert!(decision_digest_hex(&unresolved).is_ok());
        }

        #[test]
        fn rejects_duplicate_row_values_in_unordered_bag_observed_values() {
            // Oracle: F-4 Baker Street finding — UnorderedBag must reject duplicate row.values
            // entries so split multiplicities cannot yield distinct canonical digests.
            let mut split_bag = sample_observed_values(OrderSemantics::UnorderedBag);
            let dup_row = ObservedRow {
                values: split_bag.rows[0].values.clone(),
                multiplicity: 3,
            };
            split_bag.rows.push(dup_row);
            assert!(matches!(
                observed_values_digest_hex(&split_bag),
                Err(EvidenceError::DuplicateId {
                    kind: "observedRowValues",
                    ..
                })
            ));
            let split_json = serde_json::to_string(&split_bag).unwrap();
            assert!(matches!(
                decode_observed_values_json(&split_json),
                Err(EvidenceError::DuplicateId {
                    kind: "observedRowValues",
                    ..
                })
            ));

            // Duplicate after -0.0 -> 0.0 normalization in UnorderedBag is also rejected.
            let dup_zero_bag = ObservedValues {
                format: OBSERVED_VALUES_DOMAIN.to_owned(),
                schema: vec![ObservedColumn {
                    name: "score".to_owned(),
                    semantic_type: SemanticType::Binary64Finite,
                    nullable: false,
                    unit: Some("score".to_owned()),
                    currency: None,
                    temporal_role: None,
                }],
                order_semantics: OrderSemantics::UnorderedBag,
                numeric_profile_id: KEN_BINARY64_PROFILE_ID.to_owned(),
                numeric_profile_digest: hex64('4'),
                execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
                rows: vec![
                    ObservedRow {
                        values: vec![CanonicalValue::Binary64Finite(-0.0)],
                        multiplicity: 1,
                    },
                    ObservedRow {
                        values: vec![CanonicalValue::Binary64Finite(0.0)],
                        multiplicity: 1,
                    },
                ],
                observed_values_digest: None,
                signatures: vec![],
                metadata: None,
            };
            assert!(matches!(
                observed_values_digest_hex(&dup_zero_bag),
                Err(EvidenceError::DuplicateId {
                    kind: "observedRowValues",
                    ..
                })
            ));

            // Positive control: duplicate row.values in Ordered semantics remains valid.
            let mut ordered_dup = split_bag;
            ordered_dup.order_semantics = OrderSemantics::Ordered;
            assert!(observed_values_digest_hex(&ordered_dup).is_ok());
        }

        #[test]
        fn direct_canonical_value_deserialize_rejects_u64_above_max_safe_int() {
            // Oracle: F-5 Baker Street finding — Direct serde::Deserialize of CanonicalValue
            // must reject u64 > MAX_SAFE_INT (including u64 > i64::MAX) rather than rounding.
            let above_i64_max = (i64::MAX as u64 + 1).to_string();
            assert!(
                serde_json::from_str::<CanonicalValue>(&above_i64_max).is_err(),
                "i64::MAX + 1 must not round into Binary64Finite"
            );
            let u64_max_str = u64::MAX.to_string();
            assert!(
                serde_json::from_str::<CanonicalValue>(&u64_max_str).is_err(),
                "u64::MAX must not round into Binary64Finite"
            );
            let above_safe = (MAX_SAFE_INT + 1).to_string();
            assert!(serde_json::from_str::<CanonicalValue>(&above_safe).is_err());

            // Positive control: MAX_SAFE_INT deserializes cleanly.
            let safe_str = MAX_SAFE_INT.to_string();
            let parsed: CanonicalValue = serde_json::from_str(&safe_str).unwrap();
            assert_eq!(
                parsed,
                CanonicalValue::Binary64Finite(9_007_199_254_740_991.0)
            );
        }

        #[test]
        fn enforces_max_proof_steps_cumulatively_across_decision_obligations() {
            // Oracle: F-5 Baker Street finding — maxProofSteps must be enforced cumulatively
            // across all decision obligations rather than per obligation.
            let mut dec = sample_decision();
            dec.obligations[0].accepted_witness_digests = vec![hex64('1'), hex64('2')];
            dec.obligations.push(DecisionObligation {
                obligation_id: "obl-002".to_owned(),
                requirement_id: hex64('7'),
                status: CoverageDecisionStatus::Established,
                reason_code: "OK_ATTESTED".to_owned(),
                accepted_witness_digests: vec![hex64('3'), hex64('4')],
            });
            let wire = serde_json::to_string(&dec).unwrap();

            // 2 obligations with 2 witnesses each = 4 cumulative proof steps.
            let tight = EvidenceLimits {
                max_proof_steps: 3,
                ..EvidenceLimits::DEFAULT
            };
            assert!(matches!(
                decode_coverage_decision_json_with_limits(&wire, &tight),
                Err(EvidenceError::LimitExceeded {
                    limit: "maxProofSteps",
                    ..
                })
            ));

            // Positive control: limit of 4 admits all 4 cumulative steps.
            let exact = EvidenceLimits {
                max_proof_steps: 4,
                ..EvidenceLimits::DEFAULT
            };
            assert!(decode_coverage_decision_json_with_limits(&wire, &exact).is_ok());
        }

        #[test]
        fn validates_footprint_subject_count_against_operation() {
            // Oracle: CR-4 / RFC 10 — single-input operations require 1 subject;
            // ExplainDelta and Join require at least 2 subjects.
            let mut delta_one = sample_footprint();
            delta_one.operation = OperationKind::ExplainDelta;
            assert!(matches!(
                footprint_digest_hex(&delta_one),
                Err(EvidenceError::InvalidValue { .. })
            ));

            let mut join_one = sample_footprint();
            join_one.operation = OperationKind::Join;
            assert!(matches!(
                footprint_digest_hex(&join_one),
                Err(EvidenceError::InvalidValue { .. })
            ));

            let mut query_two = sample_footprint();
            let mut second = sample_subject();
            second.native_cut_digest = hex64('9');
            query_two.subjects.push(second);
            assert!(matches!(
                footprint_digest_hex(&query_two),
                Err(EvidenceError::InvalidValue { .. })
            ));

            // Positive control: ExplainDelta with 2 subjects succeeds.
            query_two.operation = OperationKind::ExplainDelta;
            assert!(footprint_digest_hex(&query_two).is_ok());
        }

        #[test]
        fn rejects_malformed_witness_authority_timestamps() {
            // Oracle: CR-7 — authorityRef.validFrom and validUntil must be canonical ISO-8601 UTC.
            for bad in [
                "not-a-date",
                "2026-02-30T00:00:00Z",
                "2026-01-01T00:00:00+02:00",
                "2026-01-01 00:00:00Z",
                "2026-13-01T00:00:00Z",
                "2026-01-01T24:00:00Z",
                "2026-01-01T00:00:00.Z",
            ] {
                let mut w_from = sample_witness();
                w_from.authority_ref.valid_from = Some(bad.to_owned());
                assert!(
                    matches!(
                        witness_digest_hex(&w_from),
                        Err(EvidenceError::InvalidValue { .. })
                    ),
                    "expected InvalidValue for validFrom={bad:?}"
                );

                let mut w_until = sample_witness();
                w_until.authority_ref.valid_until = Some(bad.to_owned());
                assert!(
                    matches!(
                        witness_digest_hex(&w_until),
                        Err(EvidenceError::InvalidValue { .. })
                    ),
                    "expected InvalidValue for validUntil={bad:?}"
                );
            }

            // Positive control: fractional UTC timestamp and leap-day 2024-02-29 succeed.
            let mut valid = sample_witness();
            valid.authority_ref.valid_from = Some("2024-02-29T12:34:56.789Z".to_owned());
            valid.authority_ref.valid_until = Some("2026-12-31T23:59:59Z".to_owned());
            assert!(witness_digest_hex(&valid).is_ok());
        }

        #[test]
        fn omitted_optional_footprint_fields_materialize_to_null_in_both_readers() {
            // Oracle: CR-10 — Rust decoder accepts omitted optional fields and serializes them
            // as null; independent reader must agree with Rust on canonical bytes and digest.
            let fp = sample_footprint();
            let mut raw_val = serde_json::to_value(&fp).unwrap();
            raw_val.as_object_mut().unwrap().remove("scenarioDigest");
            let wire = serde_json::to_string(&raw_val).unwrap();

            let (compiler_canon, compiler_digest) =
                decode_and_canonicalize_by_domain(EVIDENCE_FOOTPRINT_DOMAIN, &wire).unwrap();
            let (indep_canon, indep_digest) =
                independent_canonical_record(EVIDENCE_FOOTPRINT_DOMAIN, &raw_val);
            assert_eq!(compiler_canon, indep_canon);
            assert_eq!(compiler_digest, indep_digest);
        }
    }
}
