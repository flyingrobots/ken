//! Compiler frontend IR and canonical identity for KEN (`G3a`: `R01`, `R02`).
//!
//! Defines the versioned tagged logical query IR (`data-query-ir/v1`) with
//! strict validation (rejecting unknown operators, unknown fields, duplicate
//! JSON keys, unratified statistics, and invalid profiles) and domain-separated
//! canonical SHA-256 digests via [`ken_canon`].

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod admit;
pub mod ir;
pub mod typecheck;

pub use admit::{
    AdmissionError, AdmissionOutcome, AdmittedPlan, Obligation, ObligationEvidence, ObligationKind,
    ObligationStatus, admit_query, run_if_admitted,
};

pub use ir::{
    AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_DOMAIN, DATA_QUERY_IR_VERSION,
    DEFAULT_EXECUTION_PROFILE, Expr, GroupKey, IrError, Layer, LiteralValue, Measure, NullsOrder,
    ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType, SortDirection, SortKey,
    decode_query_ir_json, query_ir_digest_hex, validate_ir,
};
pub use typecheck::{
    ERR_NON_ADDITIVE_SUM, FieldMeta, MeasureLaw, RatioCohort, RelationMeta, TemporalRole,
    TypeCheckError, ZeroDenominatorPolicy, rollup_ratio_cohorts, typecheck_query_ir,
};
