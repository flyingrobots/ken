//! Authoritative source inventory binding and Parley-vous coverage reconstruction (`F04`: `EF02`, `EF04`).
//!
//! Pins an [`AuthoritativeInventory`] for a finite Parley-vous namespace, verifies every
//! required committed prefix against the inventory before scanning, resolves all Bronze
//! assertions prior to domain/temporal filtering, and records verified `ken.coverage-witness/v1`
//! and `ken.coverage-manifest/v1` artifacts while leaving native cut identity unchanged.
//!
//! # Examples
//!
//! ```
//! use ken_compiler::evidence::{
//!     CanonicalValue, CompletenessKind, DEFAULT_COVERAGE_CHECK_VERSION, FieldEquality,
//!     FieldInterval, PopulationDomain, TemporalAxis, TypedFieldRef, WitnessCheckResult,
//! };
//! use ken_compiler::{Layer, SemanticType, TemporalRole};
//! use ken_history::coverage::{
//!     DEFAULT_VERIFIER_PROFILE_ID, PARLEY_ADAPTER_ISSUER_ID, PARLEY_RESOLVER_VERSION,
//!     ReconstructionAuthority, ReconstructionRequest, SegmentSpec, SubjectBinding,
//!     pin_authoritative_inventory, reconstruct_segment_coverage,
//! };
//! use ken_history::{CaptureInput, CutFileSource, capture_manifest};
//! use parley_vous_core::memory::MemoryFilesystem;
//! use parley_vous_core::port::{Access, Filesystem, UnixNanos};
//!
//! let mut fs = MemoryFilesystem::new(UnixNanos::new(1_700_000_000_000_000_000));
//! fs.create_dir_all("/cut/repo", Access::Default)?;
//! fs.create_new(
//!     "/cut/repo/day1.jsonl",
//!     b"{\"run\":\"r1\",\"seq\":1,\"fact_id\":\"f1\",\"kind\":\"assert\",\"observed_at\":10,\"payload\":{\"day\":\"2026-01-01\",\"repo\":\"flyingrobots/ken\",\"views\":240}}\n",
//!     Access::Default,
//! )?;
//! let inputs = vec![CaptureInput {
//!     logical_name: "repo/day1.jsonl".to_owned(),
//!     path: "/cut/repo/day1.jsonl".to_owned(),
//!     source: CutFileSource::Receipt,
//! }];
//! let inventory = pin_authoritative_inventory(&fs, "gh-profile", "parley-vous.inventory/v1", &inputs)?;
//! let manifest = capture_manifest(&fs, "gh-profile", &inputs)?;
//!
//! // Reconstruct an empty complete day (2026-01-03 has zero KEN rows).
//! let req = ReconstructionRequest {
//!     segment_spec: SegmentSpec {
//!         segment_id: "seg-day3".to_owned(),
//!         witness_id: "wit-day3".to_owned(),
//!         layer: Layer::Silver,
//!         relation: "gh_profile_repo_daily".to_owned(),
//!         grain: vec!["day".to_owned(), "repo".to_owned()],
//!         fields: vec![
//!             TypedFieldRef {
//!                 field_id: "day".to_owned(),
//!                 semantic_type: SemanticType::String,
//!                 unit: Some("day".to_owned()),
//!                 currency: None,
//!                 temporal_role: Some(TemporalRole::EventTime),
//!             },
//!             TypedFieldRef {
//!                 field_id: "repo".to_owned(),
//!                 semantic_type: SemanticType::String,
//!                 unit: Some("id".to_owned()),
//!                 currency: None,
//!                 temporal_role: None,
//!             },
//!             TypedFieldRef {
//!                 field_id: "views".to_owned(),
//!                 semantic_type: SemanticType::ExactInt,
//!                 unit: Some("count".to_owned()),
//!                 currency: None,
//!                 temporal_role: None,
//!             },
//!         ],
//!         domain: PopulationDomain {
//!             equalities: vec![FieldEquality {
//!                 field_id: "repo".to_owned(),
//!                 value: CanonicalValue::String("flyingrobots/ken".to_owned()),
//!             }],
//!             key_sets: vec![],
//!             intervals: vec![FieldInterval {
//!                 field_id: "day".to_owned(),
//!                 lower_inclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
//!                 upper_exclusive: Some(CanonicalValue::String("2026-01-04".to_owned())),
//!             }],
//!             null_constraints: vec![],
//!             temporal_role: Some(TemporalRole::EventTime),
//!             unrestricted: false,
//!         },
//!         temporal_axis: Some(TemporalAxis {
//!             field_id: "day".to_owned(),
//!             temporal_role: TemporalRole::EventTime,
//!         }),
//!     },
//!     subject_binding: SubjectBinding {
//!         resolver_version: PARLEY_RESOLVER_VERSION.to_owned(),
//!         catalog_digest: "2".repeat(64),
//!         evidence_catalog_digest: None,
//!         numeric_profile_id: "bunny.exact/v1".to_owned(),
//!         numeric_profile_digest: "4".repeat(64),
//!         execution_profile: "ken.exec/v1".to_owned(),
//!         authorization_scope: "scope:public".to_owned(),
//!     },
//!     authority: ReconstructionAuthority {
//!         issuer_id: PARLEY_ADAPTER_ISSUER_ID.to_owned(),
//!         verifier_profile_id: DEFAULT_VERIFIER_PROFILE_ID.to_owned(),
//!         trust_snapshot_digest: None,
//!         valid_from: None,
//!         valid_until: None,
//!         check_version: DEFAULT_COVERAGE_CHECK_VERSION.to_owned(),
//!     },
//! };
//!
//! let cov = reconstruct_segment_coverage(&fs, "/cut", &inventory, &manifest, &req)?;
//! assert!(cov.rows.is_empty());
//! assert_eq!(cov.witness.claim_kind, CompletenessKind::EmptyCompleteRange);
//! assert_eq!(cov.witness.check_result, WitnessCheckResult::Verified);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod domain;
pub mod error;
pub mod inventory;
pub mod reconstruct;

pub use error::CoverageError;
pub use inventory::{
    AUTHORITATIVE_INVENTORY_DOMAIN, AuthoritativeInventory, INVENTORY_SCOPE_DOMAIN, InventoryEntry,
    compute_inventory_scope_digest, parse_authoritative_inventory_json,
    pin_authoritative_inventory, pin_authoritative_inventory_from_manifest,
    serialize_authoritative_inventory_jcs, validate_authoritative_inventory,
    verify_cut_against_inventory,
};
pub use reconstruct::{
    DEFAULT_VERIFIER_PROFILE_ID, PARLEY_ADAPTER_ISSUER_ID, PARLEY_RESOLVER_VERSION,
    RECONSTRUCTED_SEGMENT_DOMAIN, ReconstructedCoverage, ReconstructedSilverRow,
    ReconstructionAuthority, ReconstructionRequest, SegmentSpec, SubjectBinding,
    build_reconstructed_coverage_manifest, reconstruct_segment_coverage,
    verify_reconstructed_witness,
};
