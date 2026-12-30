//! Typed errors for F03 population constraint normalization and single-slice discharge.

use thiserror::Error;

use crate::evidence::EvidenceError;
use crate::footprint::FootprintError;
use crate::typecheck::TemporalRole;

/// Errors produced during typed domain algebra, normalization, enumeration, or slice discharge.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Underlying F02 static footprint derivation failed.
    #[error("static footprint derivation failed before domain normalization: {0}")]
    Footprint(#[from] FootprintError),
    /// Generated or validated RFC 10 evidence record failed canonical checks.
    #[error("evidence record validation failed during domain normalization: {0}")]
    Evidence(#[from] EvidenceError),
    /// Attempted to intersect or compare constraints on incompatible typed axes.
    #[error("incompatible typed axis for field {field_id:?}: {reason}")]
    IncompatibleAxis {
        /// Offending field identifier.
        field_id: String,
        /// Explanation of the semantic mismatch.
        reason: String,
    },
    /// Attempted to combine or discharge constraints with conflicting temporal bases.
    #[error(
        "mixed temporal basis: field {first_field:?} has role {first_role:?}, \
         but field {second_field:?} has role {second_role:?}"
    )]
    MixedTemporalBasis {
        /// First temporal field identifier.
        first_field: String,
        /// First temporal role.
        first_role: TemporalRole,
        /// Second temporal field identifier.
        second_field: String,
        /// Second temporal role.
        second_role: TemporalRole,
    },
    /// Calendar day bound was not a valid canonical ISO-8601 `YYYY-MM-DD` date.
    #[error("invalid ISO-8601 calendar day {value:?}: {reason}")]
    InvalidIsoDay {
        /// Offending day string.
        value: String,
        /// Validation failure detail.
        reason: &'static str,
    },
    /// Discrete range enumeration exceeded the explicit cardinality budget.
    #[error("discrete enumeration limit {limit} exceeded: max {max}")]
    EnumerationLimitExceeded {
        /// Budget dimension name.
        limit: &'static str,
        /// Configured maximum enumerated items.
        max: usize,
    },
    /// Referenced relation was missing from the semantic catalog.
    #[error("unknown relation {relation:?} in semantic catalog")]
    UnknownRelation {
        /// Missing relation name.
        relation: String,
    },
    /// Referenced field was missing from its catalog relation.
    #[error("unknown field {field_id:?} in relation {relation:?}")]
    UnknownField {
        /// Catalog relation name.
        relation: String,
        /// Missing field identifier.
        field_id: String,
    },
    /// Candidate coverage slice specification was structurally or semantically invalid.
    #[error("invalid coverage slice specification: {reason}")]
    InvalidSlice {
        /// Validation failure detail.
        reason: String,
    },
}
