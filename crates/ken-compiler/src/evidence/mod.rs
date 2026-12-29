//! Canonical RFC 10 evidence records, strict wire schemas, and G0 identity digests (`F01`: `EF01`, `EF04`).
//!
//! Defines the six independently versioned RFC 10 domains without altering v1 query
//! IR (`data-query-ir/v1`) or v1 derivation receipts:
//! - [`EVIDENCE_FOOTPRINT_DOMAIN`] (`ken.evidence-footprint/v1`)
//! - [`EVIDENCE_REQUIREMENT_DOMAIN`] (`ken.evidence-requirement/v1`)
//! - [`COVERAGE_MANIFEST_DOMAIN`] (`ken.coverage-manifest/v1`)
//! - [`COVERAGE_WITNESS_DOMAIN`] (`ken.coverage-witness/v1`)
//! - [`COVERAGE_DECISION_DOMAIN`] (`ken.coverage-decision/v1`)
//! - [`OBSERVED_VALUES_DOMAIN`] (`ken.observed-values/v1`)
//!
//! Each record:
//! - Uses lower camelCase field names, explicit arrays for collections, and strict
//!   unknown/duplicate field rejection via [`ken_canon::decode_strict_json`].
//! - Bounds input bytes, JSON nesting depth, segments, proof steps, and sort work
//!   before allocation or sorting ([`EvidenceLimits`]).
//! - Sorts canonical named sets by UTF-8 identifier bytes (then canonical JCS bytes),
//!   rejects duplicate IDs, and preserves ordered tuples (`grain`, `alternatives`,
//!   `subjects`, `obligations`, `schema`, and `Ordered` rows).
//! - Excludes its own digest, `signatures`, and operational `metadata` from its
//!   canonical digest under its literal format tag.
//!
//! # Examples
//!
//! ```
//! use ken_compiler::evidence::{
//!     CanonicalValue, CompletenessKind, EVIDENCE_REQUIREMENT_DOMAIN, EvidenceRequirement,
//!     FieldEquality, FieldInterval, PopulationDomain, RequirementQualifiers, TypedFieldRef,
//!     derive_requirement_id,
//! };
//! use ken_compiler::{Layer, SemanticType, TemporalRole};
//!
//! let mut req = EvidenceRequirement {
//!     format: EVIDENCE_REQUIREMENT_DOMAIN.to_owned(),
//!     id: String::new(),
//!     ir_path: "$.root.input.input".to_owned(),
//!     kind: CompletenessKind::CompleteRange,
//!     relation: "gh_profile_repo_daily".to_owned(),
//!     layer: Layer::Silver,
//!     grain: vec!["day".to_owned(), "repo".to_owned()],
//!     fields: vec![
//!         TypedFieldRef {
//!             field_id: "day".to_owned(),
//!             semantic_type: SemanticType::String,
//!             unit: Some("day".to_owned()),
//!             currency: None,
//!             temporal_role: Some(TemporalRole::EventTime),
//!         },
//!         TypedFieldRef {
//!             field_id: "repo".to_owned(),
//!             semantic_type: SemanticType::String,
//!             unit: Some("id".to_owned()),
//!             currency: None,
//!             temporal_role: None,
//!         },
//!     ],
//!     domain: PopulationDomain {
//!         equalities: vec![FieldEquality {
//!             field_id: "repo".to_owned(),
//!             value: CanonicalValue::String("flyingrobots/ken".to_owned()),
//!         }],
//!         key_sets: vec![],
//!         intervals: vec![FieldInterval {
//!             field_id: "day".to_owned(),
//!             lower_inclusive: Some(CanonicalValue::String("2026-01-01".to_owned())),
//!             upper_exclusive: Some(CanonicalValue::String("2026-01-03".to_owned())),
//!         }],
//!         null_constraints: vec![],
//!         temporal_role: Some(TemporalRole::EventTime),
//!         unrestricted: false,
//!     },
//!     qualifiers: RequirementQualifiers::default(),
//!     signatures: vec![],
//!     metadata: None,
//! };
//! req.id = derive_requirement_id(&req)?;
//! assert_eq!(req.id.len(), 64);
//! # Ok::<(), ken_compiler::evidence::EvidenceError>(())
//! ```

pub mod decision;
pub mod error;
pub mod footprint;
pub mod limits;
pub mod manifest;
pub mod observed_values;
pub mod requirement;
pub mod subject;
pub mod value;
pub mod witness;

pub use decision::{
    COVERAGE_DECISION_DOMAIN, CoverageDecision, CoverageDecisionStatus, DecisionObligation,
    canonical_decision_json, decision_digest_hex, decode_coverage_decision_json,
    decode_coverage_decision_json_with_limits, validate_coverage_decision,
};
pub use error::EvidenceError;
pub use footprint::{
    DEFAULT_EVIDENCE_RULESET_VERSION, EVIDENCE_FOOTPRINT_DOMAIN, EvidenceFootprint,
    PlanAlternative, PlanStrategy, canonical_footprint_json, decode_evidence_footprint_json,
    decode_evidence_footprint_json_with_limits, footprint_digest_hex, validate_evidence_footprint,
};
pub use limits::{
    EvidenceLimits, MAX_ALTERNATIVES, MAX_CLAIMS, MAX_FIELDS_PER_RECORD, MAX_IDENTIFIER_BYTES,
    MAX_JSON_DEPTH, MAX_KEY_SET_MEMBERS, MAX_OBSERVED_ROWS, MAX_PROOF_STEPS, MAX_RECORD_BYTES,
    MAX_REQUIREMENTS, MAX_SEGMENTS, MAX_SORT_WORK, MAX_SUBJECTS,
};
pub use manifest::{
    COVERAGE_MANIFEST_DOMAIN, ContentRef, CoverageClaim, CoverageManifest, EstablishmentKind,
    SegmentDescriptor, canonical_manifest_json, decode_coverage_manifest_json,
    decode_coverage_manifest_json_with_limits, manifest_digest_hex, validate_coverage_manifest,
};
pub use observed_values::{
    OBSERVED_VALUES_DOMAIN, ObservedColumn, ObservedRow, ObservedValues, OrderSemantics,
    canonical_observed_values_json, decode_observed_values_json,
    decode_observed_values_json_with_limits, observed_values_digest_hex, validate_observed_values,
};
pub use requirement::{
    EVIDENCE_REQUIREMENT_DOMAIN, EvidenceRequirement, RequirementQualifiers,
    canonical_requirement_json, decode_evidence_requirement_json,
    decode_evidence_requirement_json_with_limits, derive_requirement_id,
    validate_evidence_requirement,
};
pub use subject::{
    CompletenessKind, EvidenceSubject, FieldEquality, FieldInterval, FieldKeySet,
    FieldNullConstraint, NullConstraintKind, ObservationKind, OperationKind, OperationalMetadata,
    PopulationDomain, RecordSignature, TemporalAxis, TypedFieldRef,
};
pub use value::CanonicalValue;
pub use witness::{
    AuthorityKind, AuthorityRef, COVERAGE_WITNESS_DOMAIN, CoverageWitness,
    DEFAULT_COVERAGE_CHECK_VERSION, WitnessCheckResult, canonical_witness_json,
    decode_coverage_witness_json, decode_coverage_witness_json_with_limits,
    validate_coverage_witness, witness_digest_hex,
};
