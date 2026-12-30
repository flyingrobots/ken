//! Contract tests for M03 / J02: lowering captured Wesley IR fixtures into
//! verified `ken.evidence-catalog/v1` companions (`RFC-11` §J02, `ADR-0002`,
//! `flyingrobots/ken#82`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code fails loudly"
)]

mod ken_m03_contract {
    use std::collections::BTreeSet;

    use ken_catalog::{
        CATALOG_V2_FORMAT, CoordinateMap, EVIDENCE_CATALOG_V1_FORMAT, EvidenceCatalogError,
        EvidenceRole, KEN_EVIDENCE_PROFILE_ID, PINNED_WESLEY_IR_VERSION,
        PINNED_WESLEY_PRODUCER_CRATE, RelationshipAlignment, RelationshipCardinality,
        SemanticProfileId, WesleyLoweringError, WesleyLoweringLimits, WesleyLoweringOptions,
        build_evidence_semantic_ir, decode_wesley_ir_json, evidence_catalog_canonical_bytes,
        load_catalog_v2_json, load_evidence_catalog_v1_json, lower_wesley_ir, lower_wesley_ir_json,
        lower_wesley_semantic_ir_json,
    };
    use serde_json::{Map, Value, json};

    const CUSTOMER_ORDER_BASE_FIXTURE: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_base.json");
    const CUSTOMER_ORDER_MANUAL_COMPANION_FIXTURE: &str =
        include_str!("../../../vectors/evidence_catalog_v1_customer_order_companion.json");
    const CUSTOMER_ORDER_WESLEY_IR_FIXTURE: &str =
        include_str!("../../../vectors/wesley_m02_customer_order.ir.json");
    const CUSTOMER_ORDER_WESLEY_SEMANTIC_IR_FIXTURE: &str =
        include_str!("../../../vectors/wesley_m02_customer_order.semantic-ir.json");
    const M03_SHARED_CASES_FIXTURE: &str =
        include_str!("../../../vectors/wesley_m03_shared_cases.json");

    // Oracle: independent Python RFC 8785 JCS + SHA-256 over
    // `UTF8(domain) || 0x00 || JCS(payload)` for frozen M01/M02/M03 fixtures.
    const EXPECTED_CUSTOMER_ORDER_BASE_DIGEST: &str =
        "455637dd1f608f22e953bb118bd942638ab03d0c70c004bf9f2e81ed5e9faf9a";
    const EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST: &str =
        "893552da47ee8c7704802bba359bf6db8deaa68e4fb847d31f0d77ff3f1ebe39";
    const EXPECTED_CUSTOMER_ORDER_COMPANION_JCS: &str = concat!(
        r#"{"baseCatalogDigest":"455637dd1f608f22e953bb118bd942638ab03d0c70c004bf9f2e81ed5e9faf9a","#,
        r#""format":"ken.evidence-catalog/v1","#,
        r#""relations":{"#,
        r#""Customer":{"fields":{"#,
        r#""id":{"domain":"storeA.customer/v1","nullable":false,"roles":["pseudonymous"]},"#,
        r#""region":{"domain":null,"nullable":false,"roles":["quasi"]}"#,
        r#"},"privacyUnit":{"domain":"storeA.customer/v1","key":["id"]}},"#,
        r#""Order":{"fields":{"#,
        r#""buyer":{"domain":"storeA.customer/v1","nullable":true,"roles":["pseudonymous"]},"#,
        r#""cents":{"domain":null,"nullable":false,"roles":["sensitive"]},"#,
        r#""id":{"domain":"storeA.order/v1","nullable":false,"roles":["pseudonymous"]}"#,
        r#"},"privacyUnit":{"domain":"storeA.customer/v1","key":["buyer"]}}"#,
        r#"},"relationships":{"purchase":{"#,
        r#""alignment":"SAME_CUT","cardinality":"MANY_TO_ONE","#,
        r#""from":{"key":["buyer"],"relation":"Order"},"#,
        r#""roles":["sensitive"],"#,
        r#""to":{"key":["id"],"relation":"Customer"}"#,
        r#"}}}"#,
    );
    const EXPECTED_COMPOSITE_BASE_DIGEST: &str =
        "70e8dcac8dccec1af0f18fc812ab0669bacea53e783deef915fbb35d64926b67";
    const EXPECTED_COMPOSITE_COMPANION_DIGEST: &str =
        "0b9aa6e06fa205f20eba60e5ff27ae5ab2f18511e81a1d1270811d8a4e05e98a";
    const EXPECTED_OMITTED_COMPANION_DIGEST: &str =
        "5b61652d335508d7faba54655a6d2e722eb24c4bd3e11ffbef7e7bc3bcc48c37";

    fn parse_json(raw: &str) -> Value {
        serde_json::from_str(raw).expect("fixture JSON must parse")
    }

    fn shared_cases() -> Value {
        parse_json(M03_SHARED_CASES_FIXTURE)
    }

    fn find_type_mut<'a>(ir_json: &'a mut Value, name: &str) -> &'a mut Value {
        ir_json["types"]
            .as_array_mut()
            .expect("types array")
            .iter_mut()
            .find(|ty| ty["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("expected type {name:?}"))
    }

    fn find_field_mut<'a>(ty: &'a mut Value, name: &str) -> &'a mut Value {
        ty["fields"]
            .as_array_mut()
            .expect("fields array")
            .iter_mut()
            .find(|field| field["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("expected field {name:?}"))
    }

    mod golden {
        use super::*;

        #[test]
        fn lowering_customer_and_order_yields_exact_bytes_of_approved_manual_companion() {
            // Oracle: RFC 11 §J02 + flyingrobots/ken#82 golden acceptance + independent JCS bytes.
            assert_eq!(PINNED_WESLEY_PRODUCER_CRATE, "wesley-ir@0.4.0");
            assert_eq!(PINNED_WESLEY_IR_VERSION, "1.2.0");

            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base catalog must load");
            let manual_companion =
                load_evidence_catalog_v1_json(CUSTOMER_ORDER_MANUAL_COMPANION_FIXTURE)
                    .expect("approved manual companion must load");
            let manual_bytes = evidence_catalog_canonical_bytes(&manual_companion)
                .expect("manual companion canonical bytes");

            let lowered_pair = lower_wesley_ir_json(
                CUSTOMER_ORDER_WESLEY_IR_FIXTURE,
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect("captured Wesley IR fixture must lower and bind");

            let lowered_bytes = lowered_pair
                .companion_canonical_bytes()
                .expect("lowered companion canonical bytes");

            assert_eq!(
                lowered_bytes, manual_bytes,
                "lowered Wesley IR companion must match approved manual companion byte-for-byte"
            );
            assert_eq!(
                lowered_bytes,
                EXPECTED_CUSTOMER_ORDER_COMPANION_JCS.as_bytes(),
                "lowered canonical bytes must match independent Python JCS oracle"
            );
            assert_eq!(lowered_pair.companion(), &manual_companion);
            assert_eq!(
                lowered_pair.base_digest(),
                EXPECTED_CUSTOMER_ORDER_BASE_DIGEST
            );
            assert_eq!(
                lowered_pair.companion_digest(),
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST
            );
            assert_eq!(lowered_pair.companion().format, EVIDENCE_CATALOG_V1_FORMAT);
            assert_eq!(lowered_pair.base().format, CATALOG_V2_FORMAT);

            // Verify nullability pin against dependency drift (`wesley-ir@0.4.0`).
            assert!(
                !lowered_pair
                    .field_evidence("Customer", "id")
                    .expect("Customer.id")
                    .nullable
            );
            assert!(
                !lowered_pair
                    .field_evidence("Customer", "region")
                    .expect("Customer.region")
                    .nullable
            );
            assert!(
                !lowered_pair
                    .field_evidence("Order", "id")
                    .expect("Order.id")
                    .nullable
            );
            assert!(
                lowered_pair
                    .field_evidence("Order", "buyer")
                    .expect("Order.buyer")
                    .nullable,
                "Order.buyer must remain nullable (ID vs ID!)"
            );
            assert!(
                !lowered_pair
                    .field_evidence("Order", "cents")
                    .expect("Order.cents")
                    .nullable
            );
        }

        #[test]
        fn lowering_captured_semantic_ir_envelope_matches_manual_companion_bytes() {
            // Oracle: RFC 11 §J02 SemanticIrV1 envelope interchange.
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base catalog must load");
            let m02_profile = SemanticProfileId::try_from("ken.m02.transport/v1".to_owned())
                .expect("valid profile id");

            let lowered_pair = lower_wesley_semantic_ir_json(
                CUSTOMER_ORDER_WESLEY_SEMANTIC_IR_FIXTURE,
                &m02_profile,
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect("captured SemanticIrV1 fixture must lower cleanly");

            assert_eq!(
                lowered_pair
                    .companion_canonical_bytes()
                    .expect("canonical bytes"),
                EXPECTED_CUSTOMER_ORDER_COMPANION_JCS.as_bytes()
            );
            assert_eq!(
                lowered_pair.companion_digest(),
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST
            );

            // Packaging the lowered companion back into a SemanticIrV1 envelope preserves identity.
            let ir = decode_wesley_ir_json(
                CUSTOMER_ORDER_WESLEY_IR_FIXTURE,
                &WesleyLoweringLimits::default(),
            )
            .expect("Wesley IR decodes");
            let envelope =
                build_evidence_semantic_ir(ir, &lowered_pair).expect("envelope constructs");
            let ken_profile = SemanticProfileId::try_from(KEN_EVIDENCE_PROFILE_ID.to_owned())
                .expect("valid ken profile id");
            let model = envelope
                .model_for(&ken_profile)
                .expect("envelope carries ken.evidence-catalog/v1 profile");
            assert_eq!(model, lowered_pair.companion());
        }

        #[test]
        fn lowers_composite_keys_repeatable_links_and_g0_directives_to_exact_manual_bytes() {
            // Oracle: RFC 11 §J02 (composite keys, repeatable @kenLink, G0 @measure/@temporal).
            let cases = shared_cases();
            let case = &cases["compositeKeyCase"];
            let base = load_catalog_v2_json(&case["baseCatalog"].to_string())
                .expect("composite base catalog loads");
            let manual = load_evidence_catalog_v1_json(&case["expectedCompanion"].to_string())
                .expect("composite manual companion loads");
            let manual_bytes =
                evidence_catalog_canonical_bytes(&manual).expect("manual canonical bytes");

            let lowered = lower_wesley_ir_json(
                &case["wesleyIr"].to_string(),
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect("composite Wesley IR with G0 directives must lower");

            assert_eq!(
                lowered.companion_canonical_bytes().expect("lowered bytes"),
                manual_bytes
            );
            assert_eq!(lowered.base_digest(), EXPECTED_COMPOSITE_BASE_DIGEST);
            assert_eq!(
                lowered.companion_digest(),
                EXPECTED_COMPOSITE_COMPANION_DIGEST
            );

            let purchase = lowered.relationship("purchase").expect("purchase link");
            assert_eq!(purchase.from.key, vec!["tenant_id", "buyer_id"]);
            assert_eq!(purchase.to.key, vec!["tenant_id", "id"]);
            assert_eq!(purchase.cardinality, RelationshipCardinality::ManyToOne);
            assert_eq!(purchase.alignment, RelationshipAlignment::SameCut);

            let gift = lowered.relationship("gift").expect("gift link");
            assert_eq!(gift.from.key, vec!["tenant_id", "recipient_id"]);
            assert_eq!(gift.to.key, vec!["tenant_id", "id"]);
            assert_eq!(
                gift.roles,
                vec![EvidenceRole::Quasi, EvidenceRole::Sensitive]
            );
        }

        #[test]
        fn coordinate_map_resolves_graphql_names_to_stable_base_catalog_ids() {
            // Oracle: RFC 11 §J02 + #82 Approach ("Map IR coordinates to stable base IDs").
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base catalog loads");

            let mut renamed_ir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            {
                let cust = find_type_mut(&mut renamed_ir, "Customer");
                cust["name"] = json!("GqlCustomer");
                cust["directives"]["kenUnit"]["key"] = json!(["customerId"]);
                find_field_mut(cust, "id")["name"] = json!("customerId");
                find_field_mut(cust, "region")["name"] = json!("regionCode");
            }
            {
                let ord = find_type_mut(&mut renamed_ir, "Order");
                ord["name"] = json!("GqlOrder");
                ord["directives"]["kenUnit"]["key"] = json!(["buyerId"]);
                ord["directives"]["kenLink"]["key"] = json!(["buyerId"]);
                ord["directives"]["kenLink"]["to"] = json!("GqlCustomer");
                ord["directives"]["kenLink"]["target"] = json!(["customerId"]);
                find_field_mut(ord, "id")["name"] = json!("orderId");
                find_field_mut(ord, "buyer")["name"] = json!("buyerId");
                find_field_mut(ord, "cents")["name"] = json!("amountCents");
            }

            let coordinates = CoordinateMap::identity()
                .with_relation("GqlCustomer", "Customer")
                .with_relation("GqlOrder", "Order")
                .with_field("GqlCustomer", "customerId", "id")
                .with_field("GqlCustomer", "regionCode", "region")
                .with_field("GqlOrder", "orderId", "id")
                .with_field("GqlOrder", "buyerId", "buyer")
                .with_field("GqlOrder", "amountCents", "cents");

            let options = WesleyLoweringOptions {
                limits: WesleyLoweringLimits::default(),
                coordinates,
            };

            let lowered = lower_wesley_ir_json(&renamed_ir.to_string(), &base, &options)
                .expect("mapped GraphQL coordinates must lower to base catalog IDs");

            assert_eq!(
                lowered
                    .companion_canonical_bytes()
                    .expect("canonical bytes"),
                EXPECTED_CUSTOMER_ORDER_COMPANION_JCS.as_bytes()
            );
            assert_eq!(
                lowered.companion_digest(),
                EXPECTED_CUSTOMER_ORDER_COMPANION_DIGEST
            );
        }
    }

    mod boundary {
        use super::*;

        #[test]
        fn omitted_annotations_produce_explicit_unknown_role_and_null_domain_never_public() {
            // Oracle: RFC 11 §J02 + flyingrobots/ken#82 boundary acceptance.
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base catalog loads");
            let cases = shared_cases();
            let case = &cases["omittedAnnotationsCase"];
            let manual = load_evidence_catalog_v1_json(&case["expectedCompanion"].to_string())
                .expect("manual omitted-annotations companion loads");
            let manual_bytes =
                evidence_catalog_canonical_bytes(&manual).expect("manual canonical bytes");

            let lowered = lower_wesley_ir_json(
                &case["wesleyIr"].to_string(),
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect("omitted annotations must lower with explicit unknown roles");

            assert_eq!(
                lowered.companion_canonical_bytes().expect("lowered bytes"),
                manual_bytes
            );
            assert_eq!(
                lowered.companion_digest(),
                EXPECTED_OMITTED_COMPANION_DIGEST
            );

            // Missing @kenUnit materializes as null privacyUnit.
            assert!(
                lowered
                    .relation_evidence("Customer")
                    .expect("Customer")
                    .privacy_unit
                    .is_none()
            );

            // Missing @kenField -> unknown role, null domain, never public.
            let region = lowered
                .field_evidence("Customer", "region")
                .expect("Customer.region");
            assert_eq!(region.roles, vec![EvidenceRole::Unknown]);
            assert_eq!(region.domain, None);

            let order_id = lowered.field_evidence("Order", "id").expect("Order.id");
            assert_eq!(order_id.roles, vec![EvidenceRole::Unknown]);
            assert_eq!(order_id.domain, None);

            // @kenField with domain but omitted roles -> unknown role, preserved domain + nullability.
            let buyer = lowered
                .field_evidence("Order", "buyer")
                .expect("Order.buyer");
            assert_eq!(buyer.roles, vec![EvidenceRole::Unknown]);
            assert_eq!(buyer.domain.as_deref(), Some("storeA.customer/v1"));
            assert!(buyer.nullable);

            // @kenField with explicit null roles -> unknown role, never public.
            let cents = lowered
                .field_evidence("Order", "cents")
                .expect("Order.cents");
            assert_eq!(cents.roles, vec![EvidenceRole::Unknown]);
            assert_eq!(cents.domain, None);

            // Existing G0 @measure directive without @kenField must still emit explicit unknown.
            let mut measure_only_ir = case["wesleyIr"].clone();
            find_field_mut(find_type_mut(&mut measure_only_ir, "Order"), "cents")["directives"] = json!({
                "measure": {
                    "kind": "OrderAmountCents",
                    "unit": "cent",
                    "additiveAcross": ["id"],
                    "law": "SUM"
                }
            });
            let lowered_measure_only = lower_wesley_ir_json(
                &measure_only_ir.to_string(),
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect("G0 @measure without @kenField must lower cleanly");
            assert_eq!(
                lowered_measure_only
                    .field_evidence("Order", "cents")
                    .expect("Order.cents")
                    .roles,
                vec![EvidenceRole::Unknown]
            );
        }

        #[test]
        fn reversed_relationship_keys_fail_validation() {
            // Oracle: RFC 11 §J02 + flyingrobots/ken#82 boundary acceptance.
            let cases = shared_cases();
            let case = &cases["compositeKeyCase"];
            let base = load_catalog_v2_json(&case["baseCatalog"].to_string())
                .expect("composite base catalog loads");

            // 1. Reversed source key (`["buyer_id", "tenant_id"]` vs `["tenant_id", "id"]`).
            let mut rev_from = case["wesleyIr"].clone();
            find_type_mut(&mut rev_from, "Order")["directives"]["kenLink"][0]["key"] =
                json!(["buyer_id", "tenant_id"]);
            let err = lower_wesley_ir_json(
                &rev_from.to_string(),
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect_err("reversed source relationship key must fail validation");
            assert!(
                matches!(
                    err,
                    WesleyLoweringError::Evidence(
                        EvidenceCatalogError::ContradictoryDeclaration { .. }
                    )
                ),
                "expected domain mismatch ContradictoryDeclaration, got {err:?}"
            );

            // 2. Reversed target key (`["id", "tenant_id"]`).
            let mut rev_to = case["wesleyIr"].clone();
            find_type_mut(&mut rev_to, "Order")["directives"]["kenLink"][0]["target"] =
                json!(["id", "tenant_id"]);
            let err = lower_wesley_ir_json(
                &rev_to.to_string(),
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect_err("reversed target relationship key must fail validation");
            assert!(matches!(err, WesleyLoweringError::Evidence(_)));

            // 3. Reversing BOTH source and target keys still fails because target key disagrees
            // with Customer's declared ordered grain `["tenant_id", "id"]`.
            let mut rev_both = case["wesleyIr"].clone();
            {
                let link = &mut find_type_mut(&mut rev_both, "Order")["directives"]["kenLink"][0];
                link["key"] = json!(["buyer_id", "tenant_id"]);
                link["target"] = json!(["id", "tenant_id"]);
            }
            let err = lower_wesley_ir_json(
                &rev_both.to_string(),
                &base,
                &WesleyLoweringOptions::default(),
            )
            .expect_err("reversing both relationship keys must fail target grain order check");
            assert!(
                matches!(
                    &err,
                    WesleyLoweringError::Evidence(EvidenceCatalogError::TargetKeyGrainMismatch {
                        relationship,
                        ..
                    }) if relationship == "purchase"
                ),
                "expected TargetKeyGrainMismatch, got {err:?}"
            );

            // 4. Reversed single-column link direction (`Customer` linking `id` -> `Order.buyer`,
            // which is not Order's grain `["id"]`).
            let co_base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base loads");
            let mut rev_direction = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut rev_direction, "Order")["directives"]
                .as_object_mut()
                .expect("Order directives")
                .remove("kenLink");
            find_type_mut(&mut rev_direction, "Customer")["directives"]["kenLink"] = json!({
                "name": "purchase_reversed",
                "key": ["id"],
                "to": "Order",
                "target": ["buyer"],
                "cardinality": "MANY_TO_ONE",
                "alignment": "SAME_CUT",
                "roles": ["SENSITIVE"]
            });
            let err = lower_wesley_ir_json(
                &rev_direction.to_string(),
                &co_base,
                &WesleyLoweringOptions::default(),
            )
            .expect_err("reversed single-column link targeting non-grain Order.buyer must fail");
            assert!(matches!(
                err,
                WesleyLoweringError::Evidence(EvidenceCatalogError::TargetKeyGrainMismatch {
                    relationship,
                    ..
                }) if relationship == "purchase_reversed"
            ));
        }

        #[test]
        fn invalid_domain_references_fail_closed() {
            // Oracle: flyingrobots/ken#82 Test plan Edges ("invalid domain reference").
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base loads");

            // Blank domain on @kenField.
            let mut blank_field_domain = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut blank_field_domain, "Customer"), "region")["directives"]
                ["kenField"]["domain"] = json!("   ");
            assert!(matches!(
                lower_wesley_ir_json(
                    &blank_field_domain.to_string(),
                    &base,
                    &WesleyLoweringOptions::default(),
                ),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenField"
            ));

            // Control-character domain on @kenField.
            let mut ctrl_domain = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut ctrl_domain, "Customer"), "region")["directives"]["kenField"]
                ["domain"] = json!("storeA.customer/v1\n");
            assert!(matches!(
                lower_wesley_ir_json(
                    &ctrl_domain.to_string(),
                    &base,
                    &WesleyLoweringOptions::default(),
                ),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenField"
            ));

            // Non-string domain on @kenField.
            let mut int_domain = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut int_domain, "Customer"), "region")["directives"]["kenField"]
                ["domain"] = json!(42);
            assert!(matches!(
                lower_wesley_ir_json(
                    &int_domain.to_string(),
                    &base,
                    &WesleyLoweringOptions::default(),
                ),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenField"
            ));

            // Mismatched domain between @kenUnit and its single key field.
            let mut unit_domain_mismatch = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut unit_domain_mismatch, "Customer")["directives"]["kenUnit"]["domain"] =
                json!("storeB.customer/v1");
            assert!(matches!(
                lower_wesley_ir_json(
                    &unit_domain_mismatch.to_string(),
                    &base,
                    &WesleyLoweringOptions::default(),
                ),
                Err(WesleyLoweringError::Evidence(
                    EvidenceCatalogError::ContradictoryDeclaration { .. }
                ))
            ));

            // Cross-tenant domain mismatch across @kenLink endpoints.
            let mut cross_tenant = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            {
                let order = find_type_mut(&mut cross_tenant, "Order");
                order["directives"]["kenUnit"]["domain"] = json!("storeB.customer/v1");
                find_field_mut(order, "buyer")["directives"]["kenField"]["domain"] =
                    json!("storeB.customer/v1");
            }
            assert!(matches!(
                lower_wesley_ir_json(
                    &cross_tenant.to_string(),
                    &base,
                    &WesleyLoweringOptions::default(),
                ),
                Err(WesleyLoweringError::Evidence(
                    EvidenceCatalogError::ContradictoryDeclaration { .. }
                ))
            ));

            // @kenUnit referencing a field whose domain is null.
            let mut null_unit_field_domain = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut null_unit_field_domain, "Customer")["directives"]["kenUnit"]["key"] =
                json!(["region"]);
            assert!(matches!(
                lower_wesley_ir_json(
                    &null_unit_field_domain.to_string(),
                    &base,
                    &WesleyLoweringOptions::default(),
                ),
                Err(WesleyLoweringError::Evidence(
                    EvidenceCatalogError::ContradictoryDeclaration { .. }
                ))
            ));
        }

        #[test]
        fn unsupported_versions_duplicate_keys_and_unsupported_directives_fail_closed() {
            // Oracle: RFC 11 §J02 fail-closed rules on unsupported IR versions and directives.
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base loads");
            let opts = WesleyLoweringOptions::default();

            let mut bad_ver = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            bad_ver["version"] = json!("2.0.0");
            assert!(matches!(
                lower_wesley_ir_json(&bad_ver.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedIrVersion { received }) if received == "2.0.0"
            ));

            let dup_json =
                r#"{"version":"1.2.0","version":"1.2.0","types":[],"operationRoots":{}}"#;
            assert!(matches!(
                lower_wesley_ir_json(dup_json, &base, &opts),
                Err(WesleyLoweringError::Canon(_))
            ));

            let mut bad_obj_dir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_obj_dir, "Customer")["directives"]["kenExtra"] = json!({});
            assert!(matches!(
                lower_wesley_ir_json(&bad_obj_dir.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedDirective { coordinate, directive })
                    if coordinate == "Customer" && directive == "kenExtra"
            ));

            let mut bad_field_dir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut bad_field_dir, "Order"), "cents")["directives"]["kenUnknown"] =
                json!({});
            assert!(matches!(
                lower_wesley_ir_json(&bad_field_dir.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedDirective { coordinate, directive })
                    if coordinate == "Order.cents" && directive == "kenUnknown"
            ));

            let mut bad_enum_dir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_enum_dir, "KenEvidenceRole")["directives"]["kenExtra"] =
                json!({});
            assert!(matches!(
                lower_wesley_ir_json(&bad_enum_dir.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedDirective { coordinate, directive })
                    if coordinate == "KenEvidenceRole" && directive == "kenExtra"
            ));

            let mut bad_enum_val_dir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            bad_enum_val_dir["enumValueDirectives"] = json!({
                "KenEvidenceRole": {
                    "QUASI": [{ "name": "kenExtra", "arguments": {} }]
                }
            });
            assert!(matches!(
                lower_wesley_ir_json(&bad_enum_val_dir.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedDirective { coordinate, directive })
                    if coordinate == "KenEvidenceRole.QUASI" && directive == "kenExtra"
            ));

            let mut bad_schema_dir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            bad_schema_dir["schemaDirectives"] = json!({ "kenSchemaExtra": {} });
            assert!(matches!(
                lower_wesley_ir_json(&bad_schema_dir.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedDirective { coordinate, directive })
                    if coordinate == "schema" && directive == "kenSchemaExtra"
            ));

            let mut bad_arg_dir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut bad_arg_dir, "Customer"), "region")["arguments"] = json!([{
                "name": "fmt",
                "type": { "base": "String", "nullable": true, "isList": false },
                "directives": { "kenArgExtra": {} }
            }]);
            assert!(matches!(
                lower_wesley_ir_json(&bad_arg_dir.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnsupportedDirective { coordinate, directive })
                    if coordinate == "Customer.region(fmt)" && directive == "kenArgExtra"
            ));
        }

        #[test]
        fn malformed_directive_arguments_empty_roles_and_invalid_role_spellings_fail_closed() {
            // Oracle: RFC 11 §J02 strict directive shape, role spelling, and enum validation.
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base loads");
            let opts = WesleyLoweringOptions::default();

            let mut extra_field_arg = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut extra_field_arg, "Customer"), "region")["directives"]
                ["kenField"]["extra"] = json!(true);
            assert!(matches!(
                lower_wesley_ir_json(&extra_field_arg.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenField"
            ));

            let mut extra_unit_arg = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut extra_unit_arg, "Customer")["directives"]["kenUnit"]["extra"] =
                json!(true);
            assert!(matches!(
                lower_wesley_ir_json(&extra_unit_arg.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenUnit"
            ));

            let mut extra_link_arg = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut extra_link_arg, "Order")["directives"]["kenLink"]["extra"] =
                json!(true);
            assert!(matches!(
                lower_wesley_ir_json(&extra_link_arg.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenLink"
            ));

            let mut empty_roles = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut empty_roles, "Customer"), "region")["directives"]["kenField"]
                ["roles"] = json!([]);
            assert!(matches!(
                lower_wesley_ir_json(&empty_roles.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenField"
            ));

            for bad_role in ["public", "quasi", "PII", ""] {
                let mut bad_role_ir = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
                find_field_mut(find_type_mut(&mut bad_role_ir, "Customer"), "region")["directives"]
                    ["kenField"]["roles"] = json!([bad_role]);
                let err = lower_wesley_ir_json(&bad_role_ir.to_string(), &base, &opts)
                    .expect_err("invalid SDL role spelling must fail");
                assert!(
                    matches!(
                        err,
                        WesleyLoweringError::InvalidRoleSpelling { .. }
                            | WesleyLoweringError::MalformedDirective { .. }
                    ),
                    "expected InvalidRoleSpelling/MalformedDirective for {bad_role:?}, got {err:?}"
                );
            }

            let mut contra_roles = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut contra_roles, "Customer"), "region")["directives"]
                ["kenField"]["roles"] = json!(["PUBLIC", "QUASI"]);
            assert!(matches!(
                lower_wesley_ir_json(&contra_roles.to_string(), &base, &opts),
                Err(WesleyLoweringError::Evidence(
                    EvidenceCatalogError::ContradictoryRoles { .. }
                ))
            ));

            let mut bad_card = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_card, "Order")["directives"]["kenLink"]["cardinality"] =
                json!("MANY_TO_MANY");
            assert!(matches!(
                lower_wesley_ir_json(&bad_card.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenLink"
            ));

            let mut bad_align = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_align, "Order")["directives"]["kenLink"]["alignment"] =
                json!("EVENTUAL");
            assert!(matches!(
                lower_wesley_ir_json(&bad_align.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenLink"
            ));

            let mut empty_links = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut empty_links, "Order")["directives"]["kenLink"] = json!([]);
            assert!(matches!(
                lower_wesley_ir_json(&empty_links.to_string(), &base, &opts),
                Err(WesleyLoweringError::MalformedDirective { directive, .. })
                    if directive == "kenLink"
            ));
        }

        #[test]
        fn malformed_temporal_directives_fail_closed() {
            // Oracle: docs/adr/0000-g0-audit.md (`@temporal(role:)`) and `catalog::TemporalRole`.
            let cases = shared_cases();
            let case = &cases["compositeKeyCase"];
            let base = load_catalog_v2_json(&case["baseCatalog"].to_string())
                .expect("composite base catalog loads");
            let opts = WesleyLoweringOptions::default();

            // Both ratified TemporalRole values are accepted.
            for valid_role in ["EVENT_TIME", "OBSERVATION_TIME"] {
                let mut valid_ir = case["wesleyIr"].clone();
                find_field_mut(find_type_mut(&mut valid_ir, "Order"), "day")["directives"]["temporal"] =
                    json!({ "role": valid_role });
                lower_wesley_ir_json(&valid_ir.to_string(), &base, &opts).unwrap_or_else(|err| {
                    panic!("valid @temporal role {valid_role} failed: {err}")
                });
            }

            let malformed_cases = [
                json!({}),
                json!({ "role": null }),
                json!({ "role": 42 }),
                json!({ "role": "" }),
                json!({ "role": "   " }),
                json!({ "role": "event_time" }),
                json!({ "role": "INGEST_TIME" }),
                json!({ "role": "EVENT_TIME", "extra": true }),
                json!("EVENT_TIME"),
            ];

            for bad_directive in malformed_cases {
                let mut bad_ir = case["wesleyIr"].clone();
                find_field_mut(find_type_mut(&mut bad_ir, "Order"), "day")["directives"]["temporal"] =
                    bad_directive.clone();
                let err = lower_wesley_ir_json(&bad_ir.to_string(), &base, &opts)
                    .expect_err("malformed @temporal directive must fail closed");
                assert!(
                    matches!(
                        &err,
                        WesleyLoweringError::MalformedDirective {
                            coordinate,
                            directive,
                            ..
                        } if coordinate == "Order.day" && directive == "temporal"
                    ),
                    "expected MalformedDirective for Order.day @temporal on {bad_directive}, got {err:?}"
                );
            }
        }

        #[test]
        fn malformed_measure_directives_fail_closed() {
            // Oracle: docs/adr/0000-g0-audit.md (`@measure(kind:, unit:, additiveAcross:, law:)`),
            // docs/adr/rfc-01-semantic-types.md, and `catalog::MeasureLaw`.
            let cases = shared_cases();
            let case = &cases["compositeKeyCase"];
            let base = load_catalog_v2_json(&case["baseCatalog"].to_string())
                .expect("composite base catalog loads");
            let opts = WesleyLoweringOptions::default();

            // Valid NON_ADDITIVE and RATIO directives with empty additiveAcross are accepted.
            for valid_measure in [
                json!({
                    "kind": "UniqueVisitorCount",
                    "unit": "count",
                    "additiveAcross": [],
                    "law": "NON_ADDITIVE"
                }),
                json!({
                    "kind": "ConversionRate",
                    "unit": "ratio",
                    "additiveAcross": [],
                    "law": "RATIO"
                }),
                json!({
                    "kind": "OrderAmountCents",
                    "unit": "cent",
                    "additiveAcross": [],
                    "law": "SUM"
                }),
            ] {
                let mut valid_ir = case["wesleyIr"].clone();
                find_field_mut(find_type_mut(&mut valid_ir, "Order"), "cents")["directives"]["measure"] =
                    valid_measure.clone();
                lower_wesley_ir_json(&valid_ir.to_string(), &base, &opts)
                    .unwrap_or_else(|err| panic!("valid @measure {valid_measure} failed: {err}"));
            }

            let malformed_cases = [
                // Missing required keys.
                json!({}),
                json!({ "unit": "cent", "additiveAcross": ["id"], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "additiveAcross": ["id"], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": ["id"] }),
                // Unknown key.
                json!({
                    "kind": "OrderAmountCents",
                    "unit": "cent",
                    "additiveAcross": ["id"],
                    "law": "SUM",
                    "extra": true
                }),
                // Wrong value types and empty/control strings.
                json!({ "kind": 123, "unit": "cent", "additiveAcross": ["id"], "law": "SUM" }),
                json!({ "kind": "", "unit": "cent", "additiveAcross": ["id"], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": false, "additiveAcross": ["id"], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "  ", "additiveAcross": ["id"], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": "id", "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": [42], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": [""], "law": "SUM" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": ["id"], "law": 1 }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": ["id"], "law": "sum" }),
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": ["id"], "law": "AVERAGE" }),
                // Duplicate additiveAcross dimensions and incompatible law/additiveAcross combinations.
                json!({ "kind": "OrderAmountCents", "unit": "cent", "additiveAcross": ["id", "id"], "law": "SUM" }),
                json!({ "kind": "UniqueVisitorCount", "unit": "count", "additiveAcross": ["id"], "law": "NON_ADDITIVE" }),
                json!({ "kind": "ConversionRate", "unit": "ratio", "additiveAcross": ["id"], "law": "RATIO" }),
                // Non-object argument.
                json!("SUM"),
            ];

            for bad_directive in malformed_cases {
                let mut bad_ir = case["wesleyIr"].clone();
                find_field_mut(find_type_mut(&mut bad_ir, "Order"), "cents")["directives"]["measure"] =
                    bad_directive.clone();
                let err = lower_wesley_ir_json(&bad_ir.to_string(), &base, &opts)
                    .expect_err("malformed @measure directive must fail closed");
                assert!(
                    matches!(
                        &err,
                        WesleyLoweringError::MalformedDirective {
                            coordinate,
                            directive,
                            ..
                        } if coordinate == "Order.cents" && directive == "measure"
                    ),
                    "expected MalformedDirective for Order.cents @measure on {bad_directive}, got {err:?}"
                );
            }
        }

        #[test]
        fn unresolved_coordinates_nullable_grains_and_duplicate_declarations_fail_closed() {
            // Oracle: RFC 11 §J01–J02 completeness, grain non-nullability, and uniqueness checks.
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base loads");
            let opts = WesleyLoweringOptions::default();

            let mut bad_unit_field = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_unit_field, "Customer")["directives"]["kenUnit"]["key"] =
                json!(["ghost_field"]);
            assert!(matches!(
                lower_wesley_ir_json(&bad_unit_field.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnresolvedCoordinate { kind: "field", target, .. })
                    if target == "ghost_field"
            ));

            let mut bad_link_source = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_link_source, "Order")["directives"]["kenLink"]["key"] =
                json!(["ghost_buyer"]);
            assert!(matches!(
                lower_wesley_ir_json(&bad_link_source.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnresolvedCoordinate { kind: "field", target, .. })
                    if target == "ghost_buyer"
            ));

            let mut bad_link_to = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_link_to, "Order")["directives"]["kenLink"]["to"] =
                json!("GhostType");
            assert!(matches!(
                lower_wesley_ir_json(&bad_link_to.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnresolvedCoordinate { kind: "type", target, .. })
                    if target == "GhostType"
            ));

            let mut bad_link_target = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_type_mut(&mut bad_link_target, "Order")["directives"]["kenLink"]["target"] =
                json!(["ghost_id"]);
            assert!(matches!(
                lower_wesley_ir_json(&bad_link_target.to_string(), &base, &opts),
                Err(WesleyLoweringError::UnresolvedCoordinate { kind: "field", target, .. })
                    if target == "ghost_id"
            ));

            let mut extra_object = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            extra_object["types"]
                .as_array_mut()
                .expect("types")
                .push(json!({
                    "name": "GhostRelation",
                    "kind": "OBJECT",
                    "directives": {},
                    "fields": [{
                        "name": "id",
                        "type": { "base": "ID", "nullable": false, "isList": false },
                        "directives": {}
                    }]
                }));
            assert!(matches!(
                lower_wesley_ir_json(&extra_object.to_string(), &base, &opts),
                Err(WesleyLoweringError::Evidence(
                    EvidenceCatalogError::UnknownRelation { relation }
                )) if relation == "GhostRelation"
            ));

            let mut nullable_grain = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            find_field_mut(find_type_mut(&mut nullable_grain, "Customer"), "id")["type"]["nullable"] =
                json!(true);
            assert!(matches!(
                lower_wesley_ir_json(&nullable_grain.to_string(), &base, &opts),
                Err(WesleyLoweringError::Evidence(
                    EvidenceCatalogError::NullableGrainComponent { relation, field_id }
                )) if relation == "Customer" && field_id == "id"
            ));

            let mut dup_rel = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            let single_link = find_type_mut(&mut dup_rel, "Order")["directives"]["kenLink"].clone();
            find_type_mut(&mut dup_rel, "Order")["directives"]["kenLink"] =
                json!([single_link.clone(), single_link]);
            assert!(matches!(
                lower_wesley_ir_json(&dup_rel.to_string(), &base, &opts),
                Err(WesleyLoweringError::DuplicateRelationship { name }) if name == "purchase"
            ));

            let mut dup_type = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            let cust_clone = find_type_mut(&mut dup_type, "Customer").clone();
            dup_type["types"]
                .as_array_mut()
                .expect("types")
                .push(cust_clone);
            assert!(matches!(
                lower_wesley_ir_json(&dup_type.to_string(), &base, &opts),
                Err(WesleyLoweringError::DuplicateType { name }) if name == "Customer"
            ));

            let mut dup_field = parse_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE);
            let cust_id = find_field_mut(find_type_mut(&mut dup_field, "Customer"), "id").clone();
            find_type_mut(&mut dup_field, "Customer")["fields"]
                .as_array_mut()
                .expect("fields")
                .push(cust_id);
            assert!(matches!(
                lower_wesley_ir_json(&dup_field.to_string(), &base, &opts),
                Err(WesleyLoweringError::DuplicateField { relation, field })
                    if relation == "Customer" && field == "id"
            ));
        }

        #[test]
        fn profile_mismatch_invalid_coordinate_maps_and_exceeded_limits_fail_closed() {
            // Oracle: RFC 11 §J02 bounded decoding, profile identity, and coordinate hygiene.
            let base = load_catalog_v2_json(CUSTOMER_ORDER_BASE_FIXTURE)
                .expect("Customer/Order base loads");
            let opts = WesleyLoweringOptions::default();

            let wrong_profile =
                SemanticProfileId::try_from("ken.other/v1".to_owned()).expect("valid profile id");
            assert!(matches!(
                lower_wesley_semantic_ir_json(
                    CUSTOMER_ORDER_WESLEY_SEMANTIC_IR_FIXTURE,
                    &wrong_profile,
                    &base,
                    &opts,
                ),
                Err(WesleyLoweringError::ProfileMismatch { expected, found })
                    if expected == "ken.other/v1" && found == "ken.m02.transport/v1"
            ));

            let dangling_map = WesleyLoweringOptions {
                limits: WesleyLoweringLimits::default(),
                coordinates: CoordinateMap::identity().with_relation("MissingType", "Customer"),
            };
            assert!(matches!(
                lower_wesley_ir_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE, &base, &dangling_map),
                Err(WesleyLoweringError::InvalidCoordinateMap { .. })
            ));

            let colliding_map = WesleyLoweringOptions {
                limits: WesleyLoweringLimits::default(),
                coordinates: CoordinateMap::identity()
                    .with_relation("Customer", "Customer")
                    .with_relation("Order", "Customer"),
            };
            assert!(matches!(
                lower_wesley_ir_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE, &base, &colliding_map),
                Err(WesleyLoweringError::InvalidCoordinateMap { .. })
            ));

            let tiny_bytes_opts = WesleyLoweringOptions {
                limits: WesleyLoweringLimits {
                    max_json_bytes: 32,
                    ..WesleyLoweringLimits::default()
                },
                coordinates: CoordinateMap::identity(),
            };
            assert!(matches!(
                lower_wesley_ir_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE, &base, &tiny_bytes_opts),
                Err(WesleyLoweringError::LimitExceeded {
                    limit: "max_json_bytes",
                    max: 32,
                    ..
                })
            ));

            let tiny_rel_opts = WesleyLoweringOptions {
                limits: WesleyLoweringLimits {
                    max_relations: 1,
                    ..WesleyLoweringLimits::default()
                },
                coordinates: CoordinateMap::identity(),
            };
            assert!(matches!(
                lower_wesley_ir_json(CUSTOMER_ORDER_WESLEY_IR_FIXTURE, &base, &tiny_rel_opts),
                Err(WesleyLoweringError::LimitExceeded {
                    limit: "max_relations",
                    max: 1,
                    observed: 2,
                })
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
        fn shuffled_equivalent_wesley_ir_yields_identical_bytes_and_unresolved_coordinate_fails() {
            // Oracle: flyingrobots/ken#82 Fuzz and stress ("Compare shuffled equivalent SDL files
            // and one deliberately unresolved coordinate").
            let cases = shared_cases();
            let case = &cases["compositeKeyCase"];
            let base = load_catalog_v2_json(&case["baseCatalog"].to_string())
                .expect("composite base catalog loads");
            let opts = WesleyLoweringOptions::default();

            let role_perms = all_permutations(&["DIRECT", "PSEUDONYMOUS", "QUASI", "SENSITIVE"]);
            assert_eq!(role_perms.len(), 24);

            let mut expected_bytes: Option<Vec<u8>> = None;
            let mut witnessed_variants = BTreeSet::new();

            for (idx, roles) in role_perms.iter().enumerate() {
                let mut ir_val = case["wesleyIr"].clone();

                // Assign permuted role lists to a field and a relationship.
                find_field_mut(find_type_mut(&mut ir_val, "Customer"), "region")["directives"]["kenField"]
                    ["roles"] = json!(roles);
                find_type_mut(&mut ir_val, "Order")["directives"]["kenLink"][1]["roles"] =
                    json!(roles);

                // Shuffle type order, field order, repeatable link order, and JSON key order.
                if idx % 2 == 1 {
                    ir_val["types"].as_array_mut().expect("types").reverse();
                }
                if (idx / 2) % 2 == 1 {
                    for ty in ir_val["types"].as_array_mut().expect("types") {
                        if let Some(fields) = ty["fields"].as_array_mut() {
                            fields.reverse();
                        }
                    }
                }
                if (idx / 4) % 2 == 1 {
                    find_type_mut(&mut ir_val, "Order")["directives"]["kenLink"]
                        .as_array_mut()
                        .expect("kenLink array")
                        .reverse();
                }
                let encoded = if (idx / 8) % 2 == 1 {
                    reverse_object_keys_recursive(&ir_val).to_string()
                } else {
                    ir_val.to_string()
                };

                witnessed_variants.insert(idx % 16);

                let ir = decode_wesley_ir_json(&encoded, &opts.limits)
                    .expect("shuffled IR decodes cleanly");
                let pair = lower_wesley_ir(&ir, &base, &opts)
                    .expect("shuffled equivalent IR must lower cleanly");
                let bytes = pair
                    .companion_canonical_bytes()
                    .expect("lowered canonical bytes");

                match &expected_bytes {
                    Some(prev) => assert_eq!(&bytes, prev, "seed {idx} diverged"),
                    None => expected_bytes = Some(bytes),
                }

                // Deliberately unresolved coordinate injected into the same shuffled IR must fail.
                let mut broken = ir_val;
                find_type_mut(&mut broken, "Order")["directives"]["kenLink"][0]["target"] =
                    json!(["tenant_id", "unresolved_col"]);
                let err = lower_wesley_ir_json(&broken.to_string(), &base, &opts)
                    .expect_err("deliberately unresolved coordinate must fail");
                assert!(matches!(
                    err,
                    WesleyLoweringError::UnresolvedCoordinate {
                        kind: "field",
                        target,
                        ..
                    } if target == "unresolved_col"
                ));
            }

            // Harvest witness check (Testing Standards Rule 2): all 16 structural shuffle combos ran.
            assert_eq!(witnessed_variants.len(), 16);
            assert!(expected_bytes.is_some());
        }
    }
}
