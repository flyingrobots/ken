//! Contract tests for M01 / J01: strict validation, canonical digesting, and
//! binding of `ken.evidence-catalog/v1` companions against unchanged
//! `wesley-data-catalog/v2` base catalogs (`RFC-11` §J01, `ADR-0002`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_m01_contract {
    use std::cell::Cell;

    use ken_catalog::{
        CATALOG_V1_FORMAT, CATALOG_V2_DOMAIN, CATALOG_V2_FORMAT, CatalogArtifact, CatalogError,
        CheckedCatalogPair, CompatError, EVIDENCE_CATALOG_V1_DOMAIN, EVIDENCE_CATALOG_V1_FORMAT,
        EvidenceCatalogError, EvidenceRole, RelationshipAlignment, RelationshipCardinality,
        catalog_digest_hex, digest_for_domain, evidence_catalog_digest_hex,
        load_catalog_compat_json, load_catalog_v1_json, load_catalog_v2_json,
        load_checked_catalog_pair_json, load_evidence_catalog_v1_json,
        load_pinned_catalog_pair_json, load_required_catalog_pair_json,
    };
    use serde_json::{Map, Value, json};

    const LEGACY_V1_FIXTURE: &str = include_str!("../../../vectors/catalog_v1_valid.json");
    const LEGACY_V2_FIXTURE: &str = include_str!("../../../vectors/catalog_v2_valid.json");
    const LEGACY_V2_COMPANION_FIXTURE: &str =
        include_str!("../../../vectors/evidence_catalog_v1_valid.json");
    const CUSTOMER_ORDER_BASE_FIXTURE: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const CUSTOMER_ORDER_COMPANION_FIXTURE: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");

    // Oracle: independent Python RFC 8785 JCS + SHA-256 over
    // `UTF8(domain) || 0x00 || JCS(payload)` for each frozen vector.
    const EXPECTED_LEGACY_V2_DIGEST: &str =
        "b8b0edb96719e63ecb4f7ecd63eaaa47f13dc9dee7319663ad882a2fcfadff21";
    const EXPECTED_LEGACY_COMPANION_DIGEST: &str =
        "5a733a4f2b6b16b3a70ebe4ef86bb1ba6db741375263ba3da3f0643b45cf97ad";
    const EXPECTED_CUSTOMER_ORDER_BASE_DIGEST: &str =
        "455637dd1f608f22e953bb118bd942638ab03d0c70c004bf9f2e81ed5e9faf9a";
    const EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST: &str =
        "893552da47ee8c7704802bba359bf6db8deaa68e4fb847d31f0d77ff3f1ebe39";
    const EXPECTED_ROLE_EDITED_COMPANION_DIGEST: &str =
        "ef14b54da235ed61d69cf30e646b863eec63be88a29eace8281b8c41097694aa";

    fn parse_json(raw: &str) -> Value {
        serde_json::from_str(raw).expect("fixture JSON must parse")
    }

    /// Counting stub at the provider-scan trust boundary: records whether any
    /// query scan is ever attempted after catalog-pair admission.
    struct GuardedQueryGateway {
        scans: Cell<usize>,
    }

    impl GuardedQueryGateway {
        const fn new() -> Self {
            Self {
                scans: Cell::new(0),
            }
        }

        fn execute_protected_scan(
            &self,
            base_json: &str,
            companion_json: Option<&str>,
        ) -> Result<CheckedCatalogPair, EvidenceCatalogError> {
            let pair = load_required_catalog_pair_json(base_json, companion_json)?;
            self.scans.set(self.scans.get() + 1);
            Ok(pair)
        }

        fn scan_count(&self) -> usize {
            self.scans.get()
        }
    }

    fn non_additive_field(id: &str, quantity_kind: &str) -> Value {
        json!({
            "id": id,
            "physicalType": "String",
            "semanticType": {
                "quantityKind": quantity_kind,
                "unit": "id",
                "currency": null,
                "temporalRole": null,
                "law": "NON_ADDITIVE",
                "additiveAcross": [],
                "zeroDenominator": null
            }
        })
    }

    fn composite_key_base_json() -> String {
        json!({
            "format": CATALOG_V2_FORMAT,
            "semanticProfile": "ken.semantic/v1",
            "numericProfiles": ["bunny.exact/v1", "ken.binary64.finite/v1"],
            "lawIds": ["D01", "D02", "D03", "D04", "D05", "D06", "S01"],
            "relations": [
                {
                    "name": "Customer",
                    "layer": "silver",
                    "grain": ["tenant_id", "id"],
                    "fields": [
                        non_additive_field("tenant_id", "TenantId"),
                        non_additive_field("id", "CustomerId")
                    ]
                },
                {
                    "name": "Order",
                    "layer": "silver",
                    "grain": ["tenant_id", "id"],
                    "fields": [
                        non_additive_field("tenant_id", "TenantId"),
                        non_additive_field("id", "OrderId"),
                        non_additive_field("buyer_id", "CustomerId"),
                        {
                            "id": "cents",
                            "physicalType": "Int64",
                            "semanticType": {
                                "quantityKind": "OrderAmountCents",
                                "unit": "cent",
                                "currency": "USD",
                                "temporalRole": null,
                                "law": "SUM",
                                "additiveAcross": ["tenant_id", "id"],
                                "zeroDenominator": null
                            }
                        }
                    ]
                }
            ]
        })
        .to_string()
    }

    fn composite_key_base_and_companion() -> (String, Value) {
        let base_json = composite_key_base_json();
        let base_cat = load_catalog_v2_json(&base_json).expect("composite base must load");
        let base_digest = catalog_digest_hex(&base_cat).expect("composite base digest");

        let companion_value = json!({
            "format": EVIDENCE_CATALOG_V1_FORMAT,
            "baseCatalogDigest": base_digest,
            "relations": {
                "Customer": {
                    "privacyUnit": {
                        "domain": "multi.customer/v1",
                        "key": ["tenant_id", "id"]
                    },
                    "fields": {
                        "tenant_id": {
                            "nullable": false,
                            "domain": "multi.tenant/v1",
                            "roles": ["quasi"]
                        },
                        "id": {
                            "nullable": false,
                            "domain": "multi.customer/v1",
                            "roles": ["pseudonymous"]
                        }
                    }
                },
                "Order": {
                    "privacyUnit": {
                        "domain": "multi.customer/v1",
                        "key": ["tenant_id", "buyer_id"]
                    },
                    "fields": {
                        "tenant_id": {
                            "nullable": false,
                            "domain": "multi.tenant/v1",
                            "roles": ["quasi"]
                        },
                        "id": {
                            "nullable": false,
                            "domain": "multi.order/v1",
                            "roles": ["pseudonymous"]
                        },
                        "buyer_id": {
                            "nullable": true,
                            "domain": "multi.customer/v1",
                            "roles": ["pseudonymous"]
                        },
                        "cents": {
                            "nullable": false,
                            "domain": null,
                            "roles": ["sensitive"]
                        }
                    }
                }
            },
            "relationships": {
                "purchase": {
                    "from": {
                        "relation": "Order",
                        "key": ["tenant_id", "buyer_id"]
                    },
                    "to": {
                        "relation": "Customer",
                        "key": ["tenant_id", "id"]
                    },
                    "cardinality": "MANY_TO_ONE",
                    "alignment": "SAME_CUT",
                    "roles": ["sensitive"]
                }
            }
        });

        (base_json, companion_value)
    }

    mod golden {
        use super::*;

        #[test]
        fn binds_customer_order_pair_and_keeps_v2_digest_fixed_when_role_edits() {
            let pair = load_checked_catalog_pair_json(
                CUSTOMER_ORDER_BASE_FIXTURE,
                CUSTOMER_ORDER_COMPANION_FIXTURE,
            )
            .expect("Customer/Order base and companion must bind");

            assert_eq!(pair.base().format, CATALOG_V2_FORMAT);
            assert_eq!(pair.companion().format, EVIDENCE_CATALOG_V1_FORMAT);
            assert_eq!(pair.base_digest(), EXPECTED_CUSTOMER_ORDER_BASE_DIGEST);
            assert_eq!(
                pair.companion_digest(),
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST
            );
            assert_eq!(
                pair.digests(),
                (
                    EXPECTED_CUSTOMER_ORDER_BASE_DIGEST,
                    EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST
                )
            );

            let purchase = pair
                .relationship("purchase")
                .expect("purchase relationship must exist");
            assert_eq!(purchase.cardinality, RelationshipCardinality::ManyToOne);
            assert_eq!(purchase.alignment, RelationshipAlignment::SameCut);
            assert_eq!(purchase.roles, vec![EvidenceRole::Sensitive]);

            // Mutate one role in the companion (`Customer.region`: quasi -> sensitive).
            let mut edited_json = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            edited_json["relations"]["Customer"]["fields"]["region"]["roles"] =
                json!(["sensitive"]);

            let edited_pair = load_checked_catalog_pair_json(
                CUSTOMER_ORDER_BASE_FIXTURE,
                &edited_json.to_string(),
            )
            .expect("role-edited companion must still bind to unchanged base");

            // Base v2 digest stays strictly fixed while companion digest changes.
            assert_eq!(edited_pair.base_digest(), pair.base_digest());
            assert_eq!(
                edited_pair.base_digest(),
                EXPECTED_CUSTOMER_ORDER_BASE_DIGEST
            );
            assert_ne!(edited_pair.companion_digest(), pair.companion_digest());
            assert_eq!(
                edited_pair.companion_digest(),
                EXPECTED_ROLE_EDITED_COMPANION_DIGEST
            );
        }

        #[test]
        fn binds_unchanged_legacy_catalog_v2_fixture_without_altering_v2_digest() {
            let legacy_v2 = load_catalog_v2_json(LEGACY_V2_FIXTURE).expect("legacy v2 must load");
            let standalone_v2_digest =
                catalog_digest_hex(&legacy_v2).expect("legacy v2 digest must succeed");
            assert_eq!(standalone_v2_digest, EXPECTED_LEGACY_V2_DIGEST);

            let pair =
                load_checked_catalog_pair_json(LEGACY_V2_FIXTURE, LEGACY_V2_COMPANION_FIXTURE)
                    .expect("unchanged legacy v2 fixture must bind to its companion");

            assert_eq!(pair.base_digest(), standalone_v2_digest);
            assert_eq!(pair.companion_digest(), EXPECTED_LEGACY_COMPANION_DIGEST);
            assert_ne!(pair.base_digest(), pair.companion_digest());
            assert!(
                pair.relation_evidence("repo_daily_traffic")
                    .expect("relation evidence")
                    .privacy_unit
                    .is_none()
            );
            assert_eq!(
                pair.field_evidence("repo_daily_traffic", "unique_visitors")
                    .expect("field evidence")
                    .roles,
                vec![EvidenceRole::Quasi]
            );
        }

        #[test]
        fn pinned_authority_pair_accepts_exact_digests_and_refuses_recomputed_role_edit() {
            let pinned = load_pinned_catalog_pair_json(
                CUSTOMER_ORDER_BASE_FIXTURE,
                CUSTOMER_ORDER_COMPANION_FIXTURE,
                EXPECTED_CUSTOMER_ORDER_BASE_DIGEST,
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST,
            )
            .expect("pinned authority pair must succeed");
            assert_eq!(pinned.base_digest(), EXPECTED_CUSTOMER_ORDER_BASE_DIGEST);

            // Recomputing a companion after changing a classification cannot satisfy the old pin.
            let mut edited_json = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            edited_json["relations"]["Customer"]["fields"]["region"]["roles"] =
                json!(["sensitive"]);

            let err = load_pinned_catalog_pair_json(
                CUSTOMER_ORDER_BASE_FIXTURE,
                &edited_json.to_string(),
                EXPECTED_CUSTOMER_ORDER_BASE_DIGEST,
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST,
            )
            .expect_err("recomputed companion with mutated role must fail authority pin");

            assert!(matches!(
                err,
                EvidenceCatalogError::PinnedDigestMismatch {
                    artifact: "evidence companion",
                    expected,
                    found,
                } if expected == EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST
                    && found == EXPECTED_ROLE_EDITED_COMPANION_DIGEST
            ));

            // Mismatched base digest pin is also refused cleanly.
            let base_pin_err = load_pinned_catalog_pair_json(
                CUSTOMER_ORDER_BASE_FIXTURE,
                CUSTOMER_ORDER_COMPANION_FIXTURE,
                EXPECTED_LEGACY_V2_DIGEST,
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST,
            )
            .expect_err("wrong base digest pin must fail");
            assert!(matches!(
                base_pin_err,
                EvidenceCatalogError::PinnedDigestMismatch {
                    artifact: "base catalog",
                    expected,
                    found,
                } if expected == EXPECTED_LEGACY_V2_DIGEST
                    && found == EXPECTED_CUSTOMER_ORDER_BASE_DIGEST
            ));
        }

        #[test]
        fn in_memory_digest_canonicalizes_unsorted_roles_and_into_parts_round_trips() {
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE).expect("base");
            let mut companion =
                load_evidence_catalog_v1_json(CUSTOMER_ORDER_COMPANION_FIXTURE).expect("companion");

            // Unsorted unique roles constructed in memory must still produce the canonical digest.
            let mut sorted_companion = companion.clone();
            companion
                .relations
                .get_mut("Customer")
                .expect("Customer")
                .fields
                .get_mut("region")
                .expect("region")
                .roles = vec![EvidenceRole::Sensitive, EvidenceRole::Quasi];
            sorted_companion
                .relations
                .get_mut("Customer")
                .expect("Customer")
                .fields
                .get_mut("region")
                .expect("region")
                .roles = vec![EvidenceRole::Quasi, EvidenceRole::Sensitive];

            assert_eq!(
                evidence_catalog_digest_hex(&companion).expect("unsorted in-memory digest"),
                evidence_catalog_digest_hex(&sorted_companion).expect("sorted in-memory digest"),
            );

            let pair = CheckedCatalogPair::bind_required(base.clone(), Some(companion))
                .expect("bind_required with Some must succeed");
            assert_eq!(
                pair.field_evidence("Customer", "region")
                    .expect("region")
                    .roles,
                vec![EvidenceRole::Quasi, EvidenceRole::Sensitive]
            );
            let (out_base, out_companion) = pair.into_parts();
            assert_eq!(out_base, base);
            assert_eq!(out_companion, sorted_companion);
        }

        #[test]
        fn canonicalizes_unique_coexisting_roles_by_utf8_order_and_round_trips_explicit_nulls() {
            let mut unsorted = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            unsorted["relations"]["Customer"]["fields"]["region"]["roles"] =
                json!(["sensitive", "quasi", "direct", "pseudonymous"]);

            let mut sorted = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            sorted["relations"]["Customer"]["fields"]["region"]["roles"] =
                json!(["direct", "pseudonymous", "quasi", "sensitive"]);

            let loaded_unsorted =
                load_evidence_catalog_v1_json(&unsorted.to_string()).expect("unsorted valid");
            let loaded_sorted =
                load_evidence_catalog_v1_json(&sorted.to_string()).expect("sorted valid");

            assert_eq!(
                loaded_unsorted.relations["Customer"].fields["region"].roles,
                vec![
                    EvidenceRole::Direct,
                    EvidenceRole::Pseudonymous,
                    EvidenceRole::Quasi,
                    EvidenceRole::Sensitive,
                ]
            );
            assert_eq!(loaded_unsorted, loaded_sorted);
            assert_eq!(
                evidence_catalog_digest_hex(&loaded_unsorted).expect("digest unsorted"),
                evidence_catalog_digest_hex(&loaded_sorted).expect("digest sorted"),
            );

            // Round-trip preserves explicit null fields (`privacyUnit: null`, `domain: null`).
            let legacy_companion =
                load_evidence_catalog_v1_json(LEGACY_V2_COMPANION_FIXTURE).expect("valid");
            let serialized = serde_json::to_string(&legacy_companion).expect("serialize");
            let reparsed =
                load_evidence_catalog_v1_json(&serialized).expect("round-trip must reload");
            assert_eq!(reparsed, legacy_companion);
            assert_eq!(
                evidence_catalog_digest_hex(&reparsed).expect("digest"),
                EXPECTED_LEGACY_COMPANION_DIGEST
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn missing_companion_returns_requires_evidence_with_zero_scans() {
            let gateway = GuardedQueryGateway::new();
            let err = gateway
                .execute_protected_scan(CUSTOMER_ORDER_BASE_FIXTURE, None)
                .expect_err("missing companion must fail closed");

            assert_eq!(err, EvidenceCatalogError::RequiresEvidence);
            assert_eq!(gateway.scan_count(), 0);
        }

        #[test]
        fn wrong_base_catalog_fails_before_any_query_scan() {
            let gateway = GuardedQueryGateway::new();

            // Valid companion for `catalog_v2_valid.json` supplied against `Customer/Order` base.
            let err = gateway
                .execute_protected_scan(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    Some(LEGACY_V2_COMPANION_FIXTURE),
                )
                .expect_err("mismatched base catalog must be refused");

            assert!(matches!(
                err,
                EvidenceCatalogError::BaseDigestMismatch { expected, found }
                    if expected == EXPECTED_CUSTOMER_ORDER_BASE_DIGEST
                        && found == EXPECTED_LEGACY_V2_DIGEST
            ));
            assert_eq!(gateway.scan_count(), 0);
        }

        #[test]
        fn rejects_non_lowercase_or_malformed_base_catalog_digest() {
            let uppercase = EXPECTED_CUSTOMER_ORDER_BASE_DIGEST.to_ascii_uppercase();
            for bad_digest in [
                uppercase.as_str(),
                "455637dd",
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
                "",
            ] {
                let mut doc = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
                doc["baseCatalogDigest"] = json!(bad_digest);
                let err = load_evidence_catalog_v1_json(&doc.to_string())
                    .expect_err("malformed baseCatalogDigest must fail");
                assert!(
                    matches!(err, EvidenceCatalogError::InvalidBaseDigest { .. }),
                    "expected InvalidBaseDigest for {bad_digest:?}, got {err:?}"
                );
            }
        }

        #[test]
        fn repeated_key_components_fail_before_any_query_scan() {
            let gateway = GuardedQueryGateway::new();

            // Repeated component in privacyUnit.key.
            let mut dup_unit = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            dup_unit["relations"]["Customer"]["privacyUnit"]["key"] = json!(["id", "id"]);
            let err = gateway
                .execute_protected_scan(CUSTOMER_ORDER_BASE_FIXTURE, Some(&dup_unit.to_string()))
                .expect_err("duplicate privacyUnit key must fail");
            assert!(matches!(
                err,
                EvidenceCatalogError::DuplicateKeyComponent { component, .. } if component == "id"
            ));

            // Repeated component in relationship from.key.
            let mut dup_from = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            dup_from["relationships"]["purchase"]["from"]["key"] = json!(["buyer", "buyer"]);
            let err = gateway
                .execute_protected_scan(CUSTOMER_ORDER_BASE_FIXTURE, Some(&dup_from.to_string()))
                .expect_err("duplicate relationship from.key must fail");
            assert!(matches!(
                err,
                EvidenceCatalogError::DuplicateKeyComponent { component, .. } if component == "buyer"
            ));

            // Repeated component in relationship to.key.
            let mut dup_to = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            dup_to["relationships"]["purchase"]["to"]["key"] = json!(["id", "id"]);
            let err = gateway
                .execute_protected_scan(CUSTOMER_ORDER_BASE_FIXTURE, Some(&dup_to.to_string()))
                .expect_err("duplicate relationship to.key must fail");
            assert!(matches!(
                err,
                EvidenceCatalogError::DuplicateKeyComponent { component, .. } if component == "id"
            ));

            assert_eq!(gateway.scan_count(), 0);
        }

        #[test]
        fn unknown_empty_duplicate_and_contradictory_roles_fail_before_any_query_scan() {
            let gateway = GuardedQueryGateway::new();

            // Unknown role tags (including uppercase SDL spelling).
            for bad_role in ["pii", "SENSITIVE", "internal", ""] {
                let mut doc = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
                doc["relations"]["Customer"]["fields"]["region"]["roles"] = json!([bad_role]);
                let err = gateway
                    .execute_protected_scan(CUSTOMER_ORDER_BASE_FIXTURE, Some(&doc.to_string()))
                    .expect_err("unknown role must fail");
                assert!(
                    matches!(err, EvidenceCatalogError::InvalidShape(_)),
                    "expected InvalidShape for unknown role {bad_role:?}, got {err:?}"
                );
            }

            // Empty role set on field and relationship.
            let mut empty_field_roles = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            empty_field_roles["relations"]["Customer"]["fields"]["region"]["roles"] = json!([]);
            assert!(matches!(
                gateway.execute_protected_scan(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    Some(&empty_field_roles.to_string())
                ),
                Err(EvidenceCatalogError::EmptyRoles { .. })
            ));

            let mut empty_rel_roles = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            empty_rel_roles["relationships"]["purchase"]["roles"] = json!([]);
            assert!(matches!(
                gateway.execute_protected_scan(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    Some(&empty_rel_roles.to_string())
                ),
                Err(EvidenceCatalogError::EmptyRoles { .. })
            ));

            // Duplicate role tag.
            let mut dup_roles = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            dup_roles["relations"]["Customer"]["fields"]["region"]["roles"] =
                json!(["quasi", "quasi"]);
            assert!(matches!(
                gateway.execute_protected_scan(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    Some(&dup_roles.to_string())
                ),
                Err(EvidenceCatalogError::DuplicateEntry { kind: "role", value, .. })
                    if value == "quasi"
            ));

            // Contradictory standalone roles (`public` and `unknown` must appear alone).
            for combo in [
                json!(["public", "quasi"]),
                json!(["unknown", "sensitive"]),
                json!(["public", "unknown"]),
                json!(["direct", "public"]),
            ] {
                let mut doc = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
                doc["relations"]["Customer"]["fields"]["region"]["roles"] = combo.clone();
                assert!(
                    matches!(
                        gateway.execute_protected_scan(
                            CUSTOMER_ORDER_BASE_FIXTURE,
                            Some(&doc.to_string())
                        ),
                        Err(EvidenceCatalogError::ContradictoryRoles { .. })
                    ),
                    "expected ContradictoryRoles for {combo}"
                );
            }

            assert_eq!(gateway.scan_count(), 0);
        }

        #[test]
        fn rejects_nullable_grain_components() {
            let mut doc = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            doc["relations"]["Customer"]["fields"]["id"]["nullable"] = json!(true);

            let err = load_checked_catalog_pair_json(CUSTOMER_ORDER_BASE_FIXTURE, &doc.to_string())
                .expect_err("nullable grain component must fail");
            assert!(matches!(
                err,
                EvidenceCatalogError::NullableGrainComponent { relation, field_id }
                    if relation == "Customer" && field_id == "id"
            ));
        }

        #[test]
        fn rejects_incomplete_or_extra_relations_and_fields() {
            // Missing relation.
            let mut missing_rel = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            missing_rel["relations"]
                .as_object_mut()
                .expect("relations map")
                .remove("Order");
            missing_rel["relationships"] = json!({});
            assert!(matches!(
                load_checked_catalog_pair_json(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    &missing_rel.to_string()
                ),
                Err(EvidenceCatalogError::MissingRelation { relation }) if relation == "Order"
            ));

            // Extra unknown relation.
            let mut extra_rel = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            extra_rel["relations"]["Ghost"] = json!({
                "privacyUnit": null,
                "fields": {
                    "id": {"nullable": false, "domain": null, "roles": ["unknown"]}
                }
            });
            assert!(matches!(
                load_checked_catalog_pair_json(CUSTOMER_ORDER_BASE_FIXTURE, &extra_rel.to_string()),
                Err(EvidenceCatalogError::UnknownRelation { relation }) if relation == "Ghost"
            ));

            // Missing field.
            let mut missing_field = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            missing_field["relations"]["Customer"]["fields"]
                .as_object_mut()
                .expect("fields map")
                .remove("region");
            assert!(matches!(
                load_checked_catalog_pair_json(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    &missing_field.to_string()
                ),
                Err(EvidenceCatalogError::MissingField { relation, field_id })
                    if relation == "Customer" && field_id == "region"
            ));

            // Extra unknown field.
            let mut extra_field = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            extra_field["relations"]["Customer"]["fields"]["shadow"] = json!({
                "nullable": true,
                "domain": null,
                "roles": ["unknown"]
            });
            assert!(matches!(
                load_checked_catalog_pair_json(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    &extra_field.to_string()
                ),
                Err(EvidenceCatalogError::UnknownField { relation, field_id })
                    if relation == "Customer" && field_id == "shadow"
            ));
        }

        #[test]
        fn rejects_unknown_members_omitted_explicit_nulls_and_duplicate_json_keys() {
            // Unknown top-level member.
            let mut top_extra = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            top_extra["note"] = json!("unexpected");
            assert!(matches!(
                load_evidence_catalog_v1_json(&top_extra.to_string()),
                Err(EvidenceCatalogError::InvalidShape(_))
            ));

            // Unknown field-level member.
            let mut field_extra = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            field_extra["relations"]["Customer"]["fields"]["id"]["extra"] = json!(true);
            assert!(matches!(
                load_evidence_catalog_v1_json(&field_extra.to_string()),
                Err(EvidenceCatalogError::InvalidShape(_))
            ));

            // Omitted explicit-null `domain` member must fail exact-member-set decoding.
            let mut omitted_domain = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            omitted_domain["relations"]["Customer"]["fields"]["region"]
                .as_object_mut()
                .expect("field object")
                .remove("domain");
            assert!(matches!(
                load_evidence_catalog_v1_json(&omitted_domain.to_string()),
                Err(EvidenceCatalogError::InvalidShape(_))
            ));

            // Omitted explicit-null `privacyUnit` member must fail exact-member-set decoding.
            let mut omitted_unit = parse_json(LEGACY_V2_COMPANION_FIXTURE);
            omitted_unit["relations"]["repo_daily_traffic"]
                .as_object_mut()
                .expect("relation object")
                .remove("privacyUnit");
            assert!(matches!(
                load_evidence_catalog_v1_json(&omitted_unit.to_string()),
                Err(EvidenceCatalogError::InvalidShape(_))
            ));

            // Duplicate JSON key rejected by strict canonical decoder.
            let dup = r#"{"format":"ken.evidence-catalog/v1","format":"ken.evidence-catalog/v1"}"#;
            assert!(matches!(
                load_evidence_catalog_v1_json(dup),
                Err(EvidenceCatalogError::Canon(_))
            ));
        }

        #[test]
        fn rejects_empty_keys_empty_fields_and_unresolved_references() {
            // Empty key tuples.
            let mut empty_unit_key = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            empty_unit_key["relations"]["Customer"]["privacyUnit"]["key"] = json!([]);
            assert!(matches!(
                load_evidence_catalog_v1_json(&empty_unit_key.to_string()),
                Err(EvidenceCatalogError::EmptyKey { .. })
            ));

            let mut empty_rel_key = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            empty_rel_key["relationships"]["purchase"]["from"]["key"] = json!([]);
            assert!(matches!(
                load_evidence_catalog_v1_json(&empty_rel_key.to_string()),
                Err(EvidenceCatalogError::EmptyKey { .. })
            ));

            // Unresolved field in privacyUnit.
            let mut bad_unit_field = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            bad_unit_field["relations"]["Customer"]["privacyUnit"]["key"] = json!(["nonexistent"]);
            assert!(matches!(
                load_evidence_catalog_v1_json(&bad_unit_field.to_string()),
                Err(EvidenceCatalogError::UnresolvedReference { kind: "field", target, .. })
                    if target == "nonexistent"
            ));

            // Unresolved relation in relationship endpoint.
            let mut bad_rel_target = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            bad_rel_target["relationships"]["purchase"]["to"]["relation"] = json!("MissingRel");
            assert!(matches!(
                load_evidence_catalog_v1_json(&bad_rel_target.to_string()),
                Err(EvidenceCatalogError::UnresolvedReference { kind: "relation", target, .. })
                    if target == "MissingRel"
            ));

            // Empty fields map on a relation.
            let mut empty_fields = parse_json(LEGACY_V2_COMPANION_FIXTURE);
            empty_fields["relations"]["repo_daily_traffic"]["fields"] = json!({});
            assert!(matches!(
                load_evidence_catalog_v1_json(&empty_fields.to_string()),
                Err(EvidenceCatalogError::EmptyRelationFields { relation })
                    if relation == "repo_daily_traffic"
            ));

            // Whitespace-only domain string.
            let mut blank_domain = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            blank_domain["relations"]["Customer"]["fields"]["region"]["domain"] = json!("   ");
            assert!(matches!(
                load_evidence_catalog_v1_json(&blank_domain.to_string()),
                Err(EvidenceCatalogError::EmptyIdentifier { .. })
            ));
        }

        #[test]
        fn rejects_contradictory_privacy_unit_and_relationship_declarations() {
            // Contradictory privacyUnit: key points to a null-domain field.
            let mut null_unit_domain = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            null_unit_domain["relations"]["Customer"]["privacyUnit"]["key"] = json!(["region"]);
            assert!(matches!(
                load_evidence_catalog_v1_json(&null_unit_domain.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));

            // Contradictory privacyUnit: single-key domain disagrees with field domain.
            let mut mismatched_unit_domain = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            mismatched_unit_domain["relations"]["Customer"]["privacyUnit"]["domain"] =
                json!("storeB.customer/v1");
            assert!(matches!(
                load_evidence_catalog_v1_json(&mismatched_unit_domain.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));

            // Contradictory relationship: mismatched tenant/identity domain between from & to.
            let mut mismatched_rel_domain = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            mismatched_rel_domain["relations"]["Order"]["fields"]["buyer"]["domain"] =
                json!("storeB.customer/v1");
            mismatched_rel_domain["relations"]["Order"]["privacyUnit"]["domain"] =
                json!("storeB.customer/v1");
            assert!(matches!(
                load_evidence_catalog_v1_json(&mismatched_rel_domain.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));

            // Contradictory relationship: target key is not target grain (`Customer.region` vs grain `["id"]`).
            let mut non_grain_target = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            non_grain_target["relations"]["Customer"]["fields"]["region"]["domain"] =
                json!("storeA.customer/v1");
            non_grain_target["relationships"]["purchase"]["to"]["key"] = json!(["region"]);
            assert!(matches!(
                load_checked_catalog_pair_json(
                    CUSTOMER_ORDER_BASE_FIXTURE,
                    &non_grain_target.to_string()
                ),
                Err(EvidenceCatalogError::TargetKeyGrainMismatch { relationship, .. })
                    if relationship == "purchase"
            ));

            // Contradictory relationship: unknown cardinality and unknown alignment tags.
            let mut bad_card = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            bad_card["relationships"]["purchase"]["cardinality"] = json!("MANY_TO_MANY");
            assert!(matches!(
                load_evidence_catalog_v1_json(&bad_card.to_string()),
                Err(EvidenceCatalogError::InvalidShape(_))
            ));

            let mut bad_align = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            bad_align["relationships"]["purchase"]["alignment"] = json!("EVENTUAL");
            assert!(matches!(
                load_evidence_catalog_v1_json(&bad_align.to_string()),
                Err(EvidenceCatalogError::InvalidShape(_))
            ));

            // Contradictory relationship: identical self-link (`from == to`).
            let mut self_link = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            self_link["relationships"]["purchase"]["from"] = json!({
                "relation": "Customer",
                "key": ["id"]
            });
            assert!(matches!(
                load_evidence_catalog_v1_json(&self_link.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));

            // Contradictory relationship: key arity mismatch (`from` has 2, `to` has 1).
            let mut arity_mismatch = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            arity_mismatch["relationships"]["purchase"]["from"]["key"] = json!(["id", "buyer"]);
            assert!(matches!(
                load_evidence_catalog_v1_json(&arity_mismatch.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));

            // Contradictory relationship: null domain on a comparison key component.
            let mut null_rel_domain = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            null_rel_domain["relations"]["Order"]["privacyUnit"] = Value::Null;
            null_rel_domain["relations"]["Order"]["fields"]["buyer"]["domain"] = Value::Null;
            assert!(matches!(
                load_evidence_catalog_v1_json(&null_rel_domain.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));
        }

        #[test]
        fn rejects_incompatible_physical_or_nominal_relationship_key_types() {
            // Change Order.buyer physicalType from String to Int64 while keeping Customer.id String.
            let mut bad_phys_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            bad_phys_base["relations"][1]["fields"][1]["physicalType"] = json!("Int64");
            let base_str = bad_phys_base.to_string();
            let base_cat = load_catalog_v2_json(&base_str).expect("valid v2 base");
            let base_digest = catalog_digest_hex(&base_cat).expect("base digest");

            let mut comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            comp["baseCatalogDigest"] = json!(base_digest);

            assert!(matches!(
                load_checked_catalog_pair_json(&base_str, &comp.to_string()),
                Err(EvidenceCatalogError::IncompatibleRelationshipKey {
                    relationship,
                    component_index: 0,
                    ..
                }) if relationship == "purchase"
            ));

            // Change Order.buyer quantityKind from CustomerId to AccountId while keeping physicalType String.
            let mut bad_nom_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            bad_nom_base["relations"][1]["fields"][1]["semanticType"]["quantityKind"] =
                json!("AccountId");
            let nom_base_str = bad_nom_base.to_string();
            let nom_base_cat = load_catalog_v2_json(&nom_base_str).expect("valid v2 base");
            let nom_base_digest = catalog_digest_hex(&nom_base_cat).expect("base digest");

            let mut nom_comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            nom_comp["baseCatalogDigest"] = json!(nom_base_digest);

            assert!(matches!(
                load_checked_catalog_pair_json(&nom_base_str, &nom_comp.to_string()),
                Err(EvidenceCatalogError::IncompatibleRelationshipKey {
                    relationship,
                    component_index: 0,
                    ..
                }) if relationship == "purchase"
            ));

            // Change Order.buyer unit from "id" to "token" while keeping quantityKind and physicalType.
            let mut bad_unit_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            bad_unit_base["relations"][1]["fields"][1]["semanticType"]["unit"] = json!("token");
            let unit_base_str = bad_unit_base.to_string();
            let unit_base_cat = load_catalog_v2_json(&unit_base_str).expect("valid v2 base");
            let unit_base_digest = catalog_digest_hex(&unit_base_cat).expect("base digest");

            let mut unit_comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            unit_comp["baseCatalogDigest"] = json!(unit_base_digest);

            assert!(matches!(
                load_checked_catalog_pair_json(&unit_base_str, &unit_comp.to_string()),
                Err(EvidenceCatalogError::IncompatibleRelationshipKey {
                    relationship,
                    component_index: 0,
                    ..
                }) if relationship == "purchase"
            ));

            // Change Order.buyer currency from null to "USD" while Customer.id has currency null.
            let mut bad_ccy_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            bad_ccy_base["relations"][1]["fields"][1]["semanticType"]["currency"] = json!("USD");
            let ccy_base_str = bad_ccy_base.to_string();
            let ccy_base_cat = load_catalog_v2_json(&ccy_base_str).expect("valid v2 base");
            let ccy_base_digest = catalog_digest_hex(&ccy_base_cat).expect("base digest");

            let mut ccy_comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            ccy_comp["baseCatalogDigest"] = json!(ccy_base_digest);

            assert!(matches!(
                load_checked_catalog_pair_json(&ccy_base_str, &ccy_comp.to_string()),
                Err(EvidenceCatalogError::IncompatibleRelationshipKey {
                    relationship,
                    component_index: 0,
                    ..
                }) if relationship == "purchase"
            ));
        }

        #[test]
        fn rejects_incompatible_temporal_role_relationship_key_types() {
            // Oracle: F-5 Baker Street finding — Relationship key endpoints must match on
            // semanticType.temporalRole as well as physicalType, quantityKind, unit, and currency.
            let mut one_sided_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            one_sided_base["relations"][1]["fields"][1]["semanticType"]["temporalRole"] =
                json!("EVENT_TIME");
            let one_sided_str = one_sided_base.to_string();
            let one_sided_cat = load_catalog_v2_json(&one_sided_str).expect("valid v2 base");
            let one_sided_digest = catalog_digest_hex(&one_sided_cat).expect("base digest");

            let mut one_sided_comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            one_sided_comp["baseCatalogDigest"] = json!(one_sided_digest);

            assert!(matches!(
                load_checked_catalog_pair_json(&one_sided_str, &one_sided_comp.to_string()),
                Err(EvidenceCatalogError::IncompatibleRelationshipKey {
                    relationship,
                    component_index: 0,
                    ..
                }) if relationship == "purchase"
            ));

            // Mismatched non-null temporal roles (`EVENT_TIME` vs `OBSERVATION_TIME`) also fail.
            let mut mismatched_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            mismatched_base["relations"][0]["fields"][0]["semanticType"]["temporalRole"] =
                json!("OBSERVATION_TIME");
            mismatched_base["relations"][1]["fields"][1]["semanticType"]["temporalRole"] =
                json!("EVENT_TIME");
            let mismatched_str = mismatched_base.to_string();
            let mismatched_cat = load_catalog_v2_json(&mismatched_str).expect("valid v2 base");
            let mismatched_digest = catalog_digest_hex(&mismatched_cat).expect("base digest");

            let mut mismatched_comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            mismatched_comp["baseCatalogDigest"] = json!(mismatched_digest);

            assert!(matches!(
                load_checked_catalog_pair_json(&mismatched_str, &mismatched_comp.to_string()),
                Err(EvidenceCatalogError::IncompatibleRelationshipKey {
                    relationship,
                    component_index: 0,
                    ..
                }) if relationship == "purchase"
            ));

            // Positive control: matching non-null temporalRole binds cleanly.
            let mut matching_base = parse_json(CUSTOMER_ORDER_BASE_FIXTURE);
            matching_base["relations"][0]["fields"][0]["semanticType"]["temporalRole"] =
                json!("EVENT_TIME");
            matching_base["relations"][1]["fields"][1]["semanticType"]["temporalRole"] =
                json!("EVENT_TIME");
            let matching_str = matching_base.to_string();
            let matching_cat = load_catalog_v2_json(&matching_str).expect("valid v2 base");
            let matching_digest = catalog_digest_hex(&matching_cat).expect("base digest");

            let mut matching_comp = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            matching_comp["baseCatalogDigest"] = json!(matching_digest);

            assert!(
                load_checked_catalog_pair_json(&matching_str, &matching_comp.to_string()).is_ok()
            );
        }

        #[test]
        fn legacy_decoders_never_accept_companion_or_silently_drop_annotations() {
            // Legacy v2 and compat decoders reject a companion document.
            assert!(matches!(
                load_catalog_v2_json(CUSTOMER_ORDER_COMPANION_FIXTURE),
                Err(CatalogError::InvalidShape(_))
            ));
            assert!(matches!(
                load_catalog_v1_json(CUSTOMER_ORDER_COMPANION_FIXTURE),
                Err(CompatError::UnsupportedFormat { found })
                    if found == EVIDENCE_CATALOG_V1_FORMAT
            ));
            assert!(matches!(
                load_catalog_compat_json(CUSTOMER_ORDER_COMPANION_FIXTURE),
                Err(CompatError::UnsupportedFormat { found })
                    if found == EVIDENCE_CATALOG_V1_FORMAT
            ));

            // Companion decoder rejects v1 and v2 catalog formats.
            assert!(matches!(
                load_evidence_catalog_v1_json(LEGACY_V2_FIXTURE),
                Err(EvidenceCatalogError::UnsupportedFormat { found })
                    if found == CATALOG_V2_FORMAT
            ));
            assert!(matches!(
                load_evidence_catalog_v1_json(LEGACY_V1_FIXTURE),
                Err(EvidenceCatalogError::UnsupportedFormat { found })
                    if found == CATALOG_V1_FORMAT
            ));

            // Injecting companion fields directly into a v2 catalog must be rejected, never dropped.
            let mut polluted_v2 = parse_json(LEGACY_V2_FIXTURE);
            polluted_v2["relationships"] = json!({});
            assert!(matches!(
                load_catalog_v2_json(&polluted_v2.to_string()),
                Err(CatalogError::InvalidShape(_))
            ));
            assert!(matches!(
                load_catalog_compat_json(&polluted_v2.to_string()),
                Err(CompatError::InvalidShape(_))
            ));

            let mut polluted_field = parse_json(LEGACY_V2_FIXTURE);
            polluted_field["relations"][0]["fields"][0]["roles"] = json!(["public"]);
            assert!(matches!(
                load_catalog_v2_json(&polluted_field.to_string()),
                Err(CatalogError::InvalidShape(_))
            ));

            // Digest domain guard refuses relabeling v2 under the companion domain.
            let artifact =
                load_catalog_compat_json(LEGACY_V2_FIXTURE).expect("legacy v2 loads via compat");
            assert!(matches!(artifact, CatalogArtifact::V2(_)));
            assert!(matches!(
                digest_for_domain(&artifact, EVIDENCE_CATALOG_V1_DOMAIN),
                Err(CompatError::DigestRelabelRejected {
                    expected_domain: CATALOG_V2_DOMAIN,
                    found_domain,
                }) if found_domain == EVIDENCE_CATALOG_V1_DOMAIN
            ));
        }
    }

    mod fuzz_and_stress {
        use super::*;

        fn reverse_object_keys_recursive(value: &Value) -> Value {
            match value {
                Value::Object(map) => {
                    let mut reversed = Map::new();
                    let entries: Vec<(&String, &Value)> = map.iter().collect();
                    for (k, v) in entries.into_iter().rev() {
                        reversed.insert(k.clone(), reverse_object_keys_recursive(v));
                    }
                    Value::Object(reversed)
                }
                Value::Array(items) => {
                    Value::Array(items.iter().map(reverse_object_keys_recursive).collect())
                }
                other => other.clone(),
            }
        }

        fn all_permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
            if items.is_empty() {
                return vec![Vec::new()];
            }
            let mut out = Vec::new();
            for i in 0..items.len() {
                let mut rest = items.to_vec();
                let picked = rest.remove(i);
                for mut tail in all_permutations(&rest) {
                    let mut row = Vec::with_capacity(items.len());
                    row.push(picked.clone());
                    row.append(&mut tail);
                    out.push(row);
                }
            }
            out
        }

        #[test]
        fn permuting_object_keys_and_all_24_role_orders_yields_identical_digest() {
            let base = parse_json(CUSTOMER_ORDER_COMPANION_FIXTURE);
            let roles = ["direct", "pseudonymous", "quasi", "sensitive"];
            let perms = all_permutations(&roles);
            assert_eq!(perms.len(), 24);

            let mut expected_digest: Option<String> = None;
            for (idx, perm) in perms.iter().enumerate() {
                let mut variant = base.clone();
                variant["relations"]["Customer"]["fields"]["region"]["roles"] = json!(perm);
                variant["relationships"]["purchase"]["roles"] = json!(perm);

                // Alternate original key order and deeply reversed JSON key order.
                let encoded = if idx % 2 == 0 {
                    variant.to_string()
                } else {
                    reverse_object_keys_recursive(&variant).to_string()
                };

                let pair = load_checked_catalog_pair_json(CUSTOMER_ORDER_BASE_FIXTURE, &encoded)
                    .expect("permuted companion must bind");
                assert_eq!(
                    pair.field_evidence("Customer", "region")
                        .expect("region field")
                        .roles,
                    vec![
                        EvidenceRole::Direct,
                        EvidenceRole::Pseudonymous,
                        EvidenceRole::Quasi,
                        EvidenceRole::Sensitive,
                    ]
                );

                match &expected_digest {
                    Some(prev) => assert_eq!(pair.companion_digest(), prev.as_str()),
                    None => expected_digest = Some(pair.companion_digest().to_owned()),
                }
            }
            assert!(expected_digest.is_some());
        }

        #[test]
        fn reversing_composite_key_breaks_relationship_and_changes_privacy_unit_digest() {
            let (base_json, companion_value) = composite_key_base_and_companion();
            let valid_pair =
                load_checked_catalog_pair_json(&base_json, &companion_value.to_string())
                    .expect("valid composite-key pair must bind");

            // 1. Reversing `from.key` fails validation (domain mismatch on component 0).
            let mut rev_from = companion_value.clone();
            rev_from["relationships"]["purchase"]["from"]["key"] = json!(["buyer_id", "tenant_id"]);
            assert!(matches!(
                load_checked_catalog_pair_json(&base_json, &rev_from.to_string()),
                Err(EvidenceCatalogError::ContradictoryDeclaration { .. })
            ));

            // 2. Reversing `to.key` fails validation (domain mismatch + target grain order).
            let mut rev_to = companion_value.clone();
            rev_to["relationships"]["purchase"]["to"]["key"] = json!(["id", "tenant_id"]);
            assert!(
                load_checked_catalog_pair_json(&base_json, &rev_to.to_string()).is_err(),
                "reversed to.key must fail validation"
            );

            // 3. Reversing BOTH `from.key` and `to.key` still fails validation because
            // target key no longer matches Customer's ordered grain `["tenant_id", "id"]`.
            let mut rev_both = companion_value.clone();
            rev_both["relationships"]["purchase"]["from"]["key"] = json!(["buyer_id", "tenant_id"]);
            rev_both["relationships"]["purchase"]["to"]["key"] = json!(["id", "tenant_id"]);
            assert!(matches!(
                load_checked_catalog_pair_json(&base_json, &rev_both.to_string()),
                Err(EvidenceCatalogError::TargetKeyGrainMismatch { relationship, .. })
                    if relationship == "purchase"
            ));

            // 4. Reversing composite `privacyUnit.key` preserves tuple order and MUST alter
            // the canonical companion digest (unlike permuting object keys or role sets).
            let mut rev_unit = companion_value;
            rev_unit["relations"]["Order"]["privacyUnit"]["key"] = json!(["buyer_id", "tenant_id"]);
            let rev_unit_pair = load_checked_catalog_pair_json(&base_json, &rev_unit.to_string())
                .expect("reordered composite privacy unit remains structurally valid");
            assert_eq!(
                rev_unit_pair.base_digest(),
                valid_pair.base_digest(),
                "base v2 digest must stay unchanged"
            );
            assert_ne!(
                rev_unit_pair.companion_digest(),
                valid_pair.companion_digest(),
                "composite key tuple order must be preserved in companion digest"
            );
        }
    }
}
