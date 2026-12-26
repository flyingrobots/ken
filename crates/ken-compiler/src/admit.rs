//! Obligation classification and zero-I/O admission gate (`G3c`: `S05`, `Q01`).
//!
//! Static validation and obligation admission run **before** any history
//! provider scan is invoked. Data-dependent obligations (such as disjointness
//! across collapsed grain dimensions) can only be discharged by verified
//! [`ObligationEvidence`] bound to the exact `(obligation_id, cut_digest,
//! catalog_digest)` triple — never by a caller-supplied boolean flag.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::ir::{AggregateOp, Expr, IrError, QueryIr, QueryNode, query_ir_digest_hex};
use crate::typecheck::{FieldMeta, RelationMeta, TypeCheckError, typecheck_query_ir};

/// Classification outcome for a compiler obligation (`S05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationStatus {
    /// Fully established statically or by matching cut/catalog-bound evidence.
    Established,
    /// Data-dependent obligation lacking valid cut- and catalog-bound evidence.
    RequiresEvidence,
    /// Statically impossible or unlawful; cannot be discharged by evidence.
    Rejected,
}

/// Kind of obligation produced by static analysis.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ObligationKind {
    /// Requires evidence that collapsed dimensions are disjoint for `SUM`.
    Disjointness {
        /// Summed measure field ID.
        field_id: String,
        /// Collapsed grain dimensions requiring disjointness evidence.
        collapsed_dimensions: Vec<String>,
    },
    /// Static semantic check failure (`E042`, unit/currency/temporal mismatch).
    StaticRejection {
        /// Diagnostic message describing the rejection.
        detail: String,
    },
}

/// A single classified obligation emitted during admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obligation {
    /// Stable obligation identifier bound by evidence records.
    pub id: String,
    /// Obligation category and parameters.
    pub kind: ObligationKind,
    /// Current admission status.
    pub status: ObligationStatus,
    /// Human-readable rationale.
    pub reason: String,
}

/// Cut- and catalog-bound evidence discharging a single data-dependent obligation.
///
/// Must bind the exact `obligation_id`, `cut_digest`, and `catalog_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObligationEvidence {
    /// Identifier of the obligation this evidence discharges.
    pub obligation_id: String,
    /// Exact provider cut digest this evidence was verified against.
    pub cut_digest: String,
    /// Exact catalog digest this evidence was verified against.
    pub catalog_digest: String,
    /// Verifier identifier that produced the evidence.
    pub verifier: String,
    /// Content digest of the underlying verification artifact.
    pub evidence_digest: String,
}

/// Proof token returned only when all obligations are [`ObligationStatus::Established`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedPlan {
    /// Canonical `data-query-ir/v1` digest of the admitted query.
    pub query_ir_digest: String,
    /// Exact provider cut digest bound to admission.
    pub cut_digest: String,
    /// Exact catalog digest bound to admission.
    pub catalog_digest: String,
    /// All classified obligations (all [`ObligationStatus::Established`]).
    pub obligations: Vec<Obligation>,
}

/// Result of running the zero-I/O admission gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// Query passed static checks and every obligation is established.
    Admitted(AdmittedPlan),
    /// Admission refused prior to any history I/O.
    Refused {
        /// Diagnostic obligations explaining the refusal.
        obligations: Vec<Obligation>,
        /// Summary reason for refusal.
        reason: String,
    },
}

/// Errors returned when admission inputs are malformed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// Query IR validation or digesting failed.
    #[error(transparent)]
    Ir(#[from] IrError),
    /// Cut digest or catalog digest was empty.
    #[error("{context} digest must not be empty")]
    EmptyDigest {
        /// Field name that was empty.
        context: &'static str,
    },
}

/// Classifies obligations and admits or refuses a query **before** any history I/O.
///
/// # Errors
///
/// Returns [`AdmissionError`] if `ir` is structurally invalid or if
/// `cut_digest` / `catalog_digest` is empty.
pub fn admit_query(
    ir: &QueryIr,
    catalog: &BTreeMap<String, RelationMeta>,
    cut_digest: &str,
    catalog_digest: &str,
    evidence: &[ObligationEvidence],
    required_disjointness_fields: &BTreeSet<String>,
) -> Result<AdmissionOutcome, AdmissionError> {
    if cut_digest.trim().is_empty() {
        return Err(AdmissionError::EmptyDigest { context: "cut" });
    }
    if catalog_digest.trim().is_empty() {
        return Err(AdmissionError::EmptyDigest { context: "catalog" });
    }

    let query_ir_digest = query_ir_digest_hex(ir)?;

    if let Err(err) = typecheck_query_ir(ir, catalog) {
        return Ok(reject_static(&err));
    }

    let mut obligations = Vec::new();
    collect_disjointness_obligations(
        &ir.root,
        catalog,
        required_disjointness_fields,
        &mut obligations,
    );

    let mut blocked = false;
    for obligation in &mut obligations {
        if evidence_matches(obligation, cut_digest, catalog_digest, evidence) {
            obligation.status = ObligationStatus::Established;
            "discharged by exact cut- and catalog-bound evidence"
                .clone_into(&mut obligation.reason);
        } else {
            obligation.status = ObligationStatus::RequiresEvidence;
            "missing or mismatched cut/catalog-bound disjointness evidence"
                .clone_into(&mut obligation.reason);
            blocked = true;
        }
    }

    if blocked {
        return Ok(AdmissionOutcome::Refused {
            obligations,
            reason: "unresolved data-dependent obligations refuse admission before history I/O"
                .to_owned(),
        });
    }

    Ok(AdmissionOutcome::Admitted(AdmittedPlan {
        query_ir_digest,
        cut_digest: cut_digest.to_owned(),
        catalog_digest: catalog_digest.to_owned(),
        obligations,
    }))
}

/// Runs `scan` **only** when `outcome` is [`AdmissionOutcome::Admitted`].
///
/// Refused plans never invoke the provider closure (`Q01`, `S05`).
#[must_use]
pub fn run_if_admitted<T>(
    outcome: &AdmissionOutcome,
    scan: impl FnOnce(&AdmittedPlan) -> T,
) -> Option<T> {
    match outcome {
        AdmissionOutcome::Admitted(plan) => Some(scan(plan)),
        AdmissionOutcome::Refused { .. } => None,
    }
}

fn reject_static(err: &TypeCheckError) -> AdmissionOutcome {
    let reason = err.to_string();
    AdmissionOutcome::Refused {
        obligations: vec![Obligation {
            id: "static.typecheck".to_owned(),
            kind: ObligationKind::StaticRejection {
                detail: reason.clone(),
            },
            status: ObligationStatus::Rejected,
            reason: reason.clone(),
        }],
        reason,
    }
}

fn evidence_matches(
    obligation: &Obligation,
    cut_digest: &str,
    catalog_digest: &str,
    evidence: &[ObligationEvidence],
) -> bool {
    evidence.iter().any(|ev| {
        ev.obligation_id == obligation.id
            && ev.cut_digest == cut_digest
            && ev.catalog_digest == catalog_digest
            && !ev.verifier.trim().is_empty()
            && !ev.evidence_digest.trim().is_empty()
    })
}

fn collect_disjointness_obligations(
    node: &QueryNode,
    catalog: &BTreeMap<String, RelationMeta>,
    required_fields: &BTreeSet<String>,
    out: &mut Vec<Obligation>,
) -> Option<RelationMeta> {
    match node {
        QueryNode::Scan { relation } => catalog.get(&relation.name).cloned(),
        QueryNode::Filter { input, .. }
        | QueryNode::Sort { input, .. }
        | QueryNode::Limit { input, .. }
        | QueryNode::Project { input, .. } => {
            collect_disjointness_obligations(input, catalog, required_fields, out)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let env = collect_disjointness_obligations(input, catalog, required_fields, out)?;
            let grouped: BTreeSet<&str> = keys
                .iter()
                .filter_map(|k| match &k.expr {
                    Expr::Field { field_id, .. } => Some(field_id.as_str()),
                    _ => None,
                })
                .collect();
            let collapsed: Vec<String> = env
                .grain
                .iter()
                .filter(|dim| !grouped.contains(dim.as_str()))
                .cloned()
                .collect();
            if !collapsed.is_empty() {
                for measure in measures {
                    if measure.op == AggregateOp::Sum
                        && let Some(Expr::Field { field_id, .. }) = &measure.expr
                        && required_fields.contains(field_id)
                        && let Some(meta) = env.fields.get(field_id)
                    {
                        push_disjointness(meta, &collapsed, out);
                    }
                }
            }
            Some(env)
        }
    }
}

fn push_disjointness(meta: &FieldMeta, collapsed: &[String], out: &mut Vec<Obligation>) {
    let mut dims = collapsed.to_vec();
    dims.sort();
    let id = format!("disjointness:{}:{}", meta.field_id, dims.join(","));
    out.push(Obligation {
        id,
        kind: ObligationKind::Disjointness {
            field_id: meta.field_id.clone(),
            collapsed_dimensions: dims,
        },
        status: ObligationStatus::RequiresEvidence,
        reason: "pending evidence check".to_owned(),
    });
}
