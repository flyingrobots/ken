//! Compiler frontend IR and canonical identity for KEN (`G3a`: `R01`, `R02`).
//!
//! Defines the versioned tagged logical query IR (`data-query-ir/v1`) with
//! strict validation (rejecting unknown operators, unknown fields, duplicate
//! JSON keys, unratified statistics, and invalid profiles) and domain-separated
//! canonical SHA-256 digests via [`ken_canon`].
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeMap;
//! use ken_compiler::{
//!     DATA_QUERY_IR_VERSION, DEFAULT_EXECUTION_PROFILE, Layer, QueryIr, QueryNode, RelationRef,
//!     query_ir_digest_hex,
//! };
//!
//! let ir = QueryIr {
//!     version: DATA_QUERY_IR_VERSION.to_owned(),
//!     numeric_profile: "bunny.exact/v1".to_owned(),
//!     execution_profile: DEFAULT_EXECUTION_PROFILE.to_owned(),
//!     parameters: BTreeMap::new(),
//!     root: QueryNode::Scan {
//!         relation: RelationRef {
//!             layer: Layer::Silver,
//!             name: "gh_repos".to_owned(),
//!             schema_digest: None,
//!         },
//!     },
//! };
//! let digest = query_ir_digest_hex(&ir)?;
//! assert_eq!(digest.len(), 64);
//! # Ok::<(), ken_compiler::IrError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::print_stdout, clippy::print_stderr, clippy::exit)]

pub mod admit;
pub mod domain;
pub mod evidence;
pub mod footprint;
pub mod ir;
pub mod sql;
pub mod trust;
pub mod typecheck;

pub use admit::{
    AdmissionError, AdmissionOutcome, AdmittedPlan, Obligation, ObligationEvidence, ObligationKind,
    ObligationStatus, admit_query, run_if_admitted,
};
pub use domain::{
    AxisDomain, AxisSpec, DemandCell, DemandSatisfiability, DischargeRefusal, DischargeVerdict,
    DomainBudget, DomainError, DomainNormalization, ResidualPredicate, ScanDemand, SliceSpec,
    WideningEvent, WideningReason, check_slice_discharge, solve_demand_from_json,
    solve_query_demand,
};
pub use footprint::{
    FootprintAnalysis, FootprintError, FootprintLimits, FootprintRequest, LocatedPredicate,
    MAX_EXPR_DEPTH, MAX_EXPR_NODES, MAX_IR_NODE_DEPTH, NodeFootprintDiagnostic, OperatorKind,
    derive_footprint_from_json, derive_query_footprint,
};

pub use ir::{
    AggregateOp, BooleanOp, CompareOp, DATA_QUERY_IR_DOMAIN, DATA_QUERY_IR_VERSION,
    DEFAULT_EXECUTION_PROFILE, Expr, GroupKey, IrError, Layer, LiteralValue, Measure, NullsOrder,
    ProjectedField, QueryIr, QueryNode, RelationRef, SemanticType, SortDirection, SortKey,
    decode_query_ir_json, query_ir_digest_hex, validate_ir,
};
pub use sql::{SqlError, parse_sql_to_ir, parse_sql_to_ir_with_profile};
pub use typecheck::{
    ERR_NON_ADDITIVE_SUM, FieldMeta, MeasureLaw, RatioCohort, RelationMeta, TemporalRole,
    TypeCheckError, ZeroDenominatorPolicy, rollup_ratio_cohorts, typecheck_query_ir,
};
