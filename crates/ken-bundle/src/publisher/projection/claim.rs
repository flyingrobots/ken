//! Distributable projected claim representation and independent replay verifier
//! (`RFC 12` §3, `ADR 0003`, `ADR 0004`, `DC02`, `U06`).
//!
//! A [`ProjectedClaim`] (`ken.projected-claim/v1`) binds a freshly materialized
//! [`ProjectedAggregateCut`], a validated public replay [`QueryIr`], the fresh
//! [`DerivationReceipt`] recomputed over that projected cut, and the canonical
//! recomputed output rows. [`replay_projected_claim_bytes`] verifies and replays
//! the claim from **only** the public bytes with zero access to private history,
//! private receipts, or private mappings.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use ken_compiler::{AdmittedPlan, Expr, QueryIr, QueryNode, query_ir_digest_hex, validate_ir};
use ken_exec::{
    DerivationReceipt, ExecContext, ExecutionMetadata, InMemoryCutProvider, Row,
    emit_derivation_receipt, execute_with_budget, verify_derivation_receipt,
};
use ken_numeric::ExactBudget;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

use super::super::policy::AnalysisLimits;
use super::cut::{
    PUBLIC_CELL_REF_PREFIX, ProjectedAggregateCut, ProjectedPublicationKind, ProjectedScalar,
    ProjectionError, canon_ser_err,
};
use super::mapping::{ByteInventorySurface, ProjectionByteInventory};

/// Wire format version tag for distributable projected claims (`U06`).
pub const PROJECTED_CLAIM_VERSION: &str = "ken.projected-claim/v1";

/// Canonical domain separator for [`ProjectedClaim`] SHA-256 digests.
pub const PROJECTED_CLAIM_DOMAIN: &str = "ken.projected-claim/v1";

/// Fixed canonical non-semantic invocation identifier used when recomputing public claims.
pub const CANONICAL_PROJECTION_INVOCATION_ID: &str = "ken.projection.replay/v1";

/// Fixed canonical non-semantic physical plan identifier used when recomputing public claims.
pub const CANONICAL_PROJECTION_PHYSICAL_PLAN_ID: &str = "ken.projection.linear/v1";

/// Canonical output row produced by recomputing `public_query` over [`ProjectedAggregateCut`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedRow {
    /// Output column values keyed by public alias.
    pub fields: BTreeMap<String, ProjectedScalar>,
    /// Sorted, deduplicated public cell references (`pubcell:...`) backing this output row.
    pub public_cell_refs: Vec<String>,
}

/// Self-contained distributable claim built strictly from approved aggregate cells
/// (`ken.projected-claim/v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectedClaim {
    /// Wire format version (`ken.projected-claim/v1`).
    pub version: String,
    /// Canonical domain-separated SHA-256 hex digest over all claim fields.
    pub claim_digest: String,
    /// Publication kind matching `projected_cut.publication_kind`.
    pub publication_kind: ProjectedPublicationKind,
    /// Freshly materialized public cut of permitted aggregate cells.
    pub projected_cut: ProjectedAggregateCut,
    /// Validated public replay query over `projected_cut.public_relation`.
    pub public_query: QueryIr,
    /// Fresh derivation receipt recomputed strictly over `projected_cut`.
    pub public_receipt: DerivationReceipt,
    /// Canonical recomputed output rows matching `public_receipt`.
    pub recomputed_rows: Vec<ProjectedRow>,
}

impl ProjectedClaim {
    /// Recomputes `public_query` from scratch over `projected_cut` and materializes a
    /// verified [`ProjectedClaim`].
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if the cut or query fails validation, execution fails,
    /// receipt verification fails, or canonical digesting fails.
    pub fn build_from_cut(
        projected_cut: ProjectedAggregateCut,
        public_query: QueryIr,
        exec_budget: ExactBudget,
    ) -> Result<Self, ProjectionError> {
        projected_cut.verify()?;
        validate_public_query_against_cut(&public_query, &projected_cut)?;

        let (rows, public_receipt) =
            execute_on_projected_cut(&projected_cut, &public_query, exec_budget)?;
        let recomputed_rows = convert_exec_rows_to_projected(&rows, &projected_cut)?;
        let publication_kind = projected_cut.publication_kind;

        let claim_digest = compute_projected_claim_digest(
            publication_kind,
            &projected_cut,
            &public_query,
            &public_receipt,
            &recomputed_rows,
        )?;

        Ok(Self {
            version: PROJECTED_CLAIM_VERSION.to_owned(),
            claim_digest,
            publication_kind,
            projected_cut,
            public_query,
            public_receipt,
            recomputed_rows,
        })
    }

    /// Serializes this claim to deterministic RFC 8785 canonical JCS bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if serialization or canonical JCS framing fails.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ProjectionError> {
        let val = serde_json::to_value(self).map_err(|e| canon_ser_err(&e))?;
        Ok(canonicalize_value_jcs(&val)?)
    }

    /// Builds a per-surface [`ProjectionByteInventory`] explaining every top-level section
    /// of this claim's canonical byte payload.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] if serialization or hashing fails.
    pub fn build_byte_inventory(
        &self,
        projected_bytes: &[u8],
        projected_bytes_digest: String,
    ) -> Result<ProjectionByteInventory, ProjectionError> {
        let mut surfaces = Vec::new();
        let sections: [(&str, JsonValue, &str); 7] = [
            (
                "version",
                JsonValue::String(self.version.clone()),
                "Projected claim wire format identifier.",
            ),
            (
                "claimDigest",
                JsonValue::String(self.claim_digest.clone()),
                "Canonical domain-separated SHA-256 commitment over the distributable claim.",
            ),
            (
                "publicationKind",
                serde_json::to_value(self.publication_kind).map_err(|e| canon_ser_err(&e))?,
                "Approved publication mode governing parent-link eligibility.",
            ),
            (
                "projectedCut",
                serde_json::to_value(&self.projected_cut).map_err(|e| canon_ser_err(&e))?,
                "Fresh public aggregate cut built solely from approved cells and public labels.",
            ),
            (
                "publicQuery",
                serde_json::to_value(&self.public_query).map_err(|e| canon_ser_err(&e))?,
                "Fixed public replay query IR scoped exclusively to projectedCut.publicRelation.",
            ),
            (
                "publicReceipt",
                serde_json::to_value(&self.public_receipt).map_err(|e| canon_ser_err(&e))?,
                "Fresh derivation receipt recomputed over projectedCut with public cell lineage only.",
            ),
            (
                "recomputedRows",
                serde_json::to_value(&self.recomputed_rows).map_err(|e| canon_ser_err(&e))?,
                "Deterministic recomputed output rows backed exclusively by public cell refs.",
            ),
        ];

        for (logical_path, val, explanation) in sections {
            let bytes = canonicalize_value_jcs(&val)?;
            surfaces.push(ByteInventorySurface {
                logical_path: logical_path.to_owned(),
                byte_len: bytes.len(),
                sha256: sha256_hex(&bytes),
                explanation: explanation.to_owned(),
            });
        }
        if let Some(parent) = &self.projected_cut.authorized_parent {
            let bytes = canonicalize_value_jcs(
                &serde_json::to_value(parent).map_err(|e| canon_ser_err(&e))?,
            )?;
            surfaces.push(ByteInventorySurface {
                logical_path: "projectedCut.authorizedParent".to_owned(),
                byte_len: bytes.len(),
                sha256: sha256_hex(&bytes),
                explanation:
                    "Explicitly authorized public parent reference bound for replayable branch publication."
                        .to_owned(),
            });
        }

        ProjectionByteInventory::build(projected_bytes_digest, projected_bytes.len(), surfaces)
    }
}

/// Independent verification and replay output produced solely from public projected bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct IndependentReplayReport {
    /// Verified canonical `ken.projected-claim/v1` digest.
    pub claim_digest: String,
    /// Verified canonical `ken.projected-aggregate-cut/v1` digest.
    pub projected_cut_digest: String,
    /// Verified fresh public projected catalog digest.
    pub public_catalog_digest: String,
    /// Verified public derivation receipt digest recomputed over `projected_cut`.
    pub public_derivation_digest: String,
    /// Verified public result digest recomputed over `projected_cut`.
    pub public_result_digest: String,
    /// Exact SHA-256 hex digest of the verified canonical `projected_bytes`.
    pub projected_bytes_digest: String,
    /// Verified publication kind.
    pub publication_kind: ProjectedPublicationKind,
    /// `true` iff `projected_cut.authorized_parent.is_some()` (always `false` for summaries).
    pub has_parent_reference: bool,
    /// Independently replayed output rows.
    pub replayed_rows: Vec<ProjectedRow>,
    /// Verified public lineage references (strictly `pubcell:...` refs from `projected_cut`).
    pub lineage_refs: Vec<String>,
}

/// Strictly decodes, verifies, and independently replays a canonical `ProjectedClaim` byte
/// payload under bounded `limits` and `exec_budget` with **zero** private inputs (`DC02`, `U06`).
///
/// Rejects:
/// - payloads exceeding `limits.max_bytes` or `limits.max_cells`,
/// - non-canonical JSON formatting, duplicate keys, trailing bytes, or unknown fields,
/// - tampered cut, catalog, cell-ref, or claim digests,
/// - unauthorized/smuggled parent references on `IndependentSummary` or `RestrictedAggregateReport`,
/// - copied private receipts whose `cut_digest`, `catalog_digest`, `authorized_scope`, or
///   `lineage_refs` fail to match the fresh projected cut and `pubcell:*` references,
/// - any execution result disagreeing with `recomputed_rows` or `public_receipt`.
///
/// # Errors
///
/// Returns [`ProjectionError`] on any limit, parse, integrity, lineage, or replay failure.
pub fn replay_projected_claim_bytes(
    projected_bytes: &[u8],
    limits: AnalysisLimits,
    exec_budget: ExactBudget,
) -> Result<IndependentReplayReport, ProjectionError> {
    if projected_bytes.len() > limits.max_bytes {
        return Err(ProjectionError::ReplayLimitExceeded {
            limit_kind: "bytes",
            limit: limits.max_bytes,
            actual: projected_bytes.len(),
        });
    }
    let decoded_value = decode_strict_json(projected_bytes)?;
    let canonical_check = canonicalize_value_jcs(&decoded_value)?;
    if canonical_check.as_slice() != projected_bytes {
        return Err(ProjectionError::VerificationFailed {
            detail: "projected claim bytes are not in canonical RFC 8785 JCS form".to_owned(),
        });
    }
    let claim: ProjectedClaim = serde_json::from_value(decoded_value).map_err(|err| {
        ProjectionError::VerificationFailed {
            detail: format!("failed to decode projected claim: {err}"),
        }
    })?;
    let bytes_digest = sha256_hex(projected_bytes);
    replay_projected_claim(&claim, bytes_digest, limits, exec_budget)
}

/// Independently verifies and replays a parsed [`ProjectedClaim`] over its own
/// [`ProjectedAggregateCut`] without accessing any private source state.
///
/// Verifies that `projected_bytes_digest` is non-empty and matches the exact SHA-256 hex digest
/// of `claim`'s canonical RFC 8785 JCS JSON bytes (and that those bytes fit within
/// `limits.max_bytes`).
///
/// # Errors
///
/// Returns [`ProjectionError`] on any limit, digest, verification, lineage, or replay mismatch.
pub fn replay_projected_claim(
    claim: &ProjectedClaim,
    projected_bytes_digest: String,
    limits: AnalysisLimits,
    exec_budget: ExactBudget,
) -> Result<IndependentReplayReport, ProjectionError> {
    if claim.version != PROJECTED_CLAIM_VERSION {
        return Err(ProjectionError::VerificationFailed {
            detail: format!(
                "unsupported projected claim version {:?}; expected {:?}",
                claim.version, PROJECTED_CLAIM_VERSION
            ),
        });
    }
    if claim.publication_kind != claim.projected_cut.publication_kind {
        return Err(ProjectionError::VerificationFailed {
            detail: "claim publicationKind disagrees with projectedCut publicationKind".to_owned(),
        });
    }
    if claim.projected_cut.cells.len() > limits.max_cells {
        return Err(ProjectionError::ReplayLimitExceeded {
            limit_kind: "cells",
            limit: limits.max_cells,
            actual: claim.projected_cut.cells.len(),
        });
    }

    let canonical_bytes = claim.to_canonical_bytes()?;
    if canonical_bytes.len() > limits.max_bytes {
        return Err(ProjectionError::ReplayLimitExceeded {
            limit_kind: "bytes",
            limit: limits.max_bytes,
            actual: canonical_bytes.len(),
        });
    }
    let expected_bytes_digest = sha256_hex(&canonical_bytes);
    if projected_bytes_digest.is_empty() || projected_bytes_digest != expected_bytes_digest {
        return Err(ProjectionError::VerificationFailed {
            detail: format!(
                "projectedBytesDigest mismatch: expected {expected_bytes_digest:?}, found {projected_bytes_digest:?}"
            ),
        });
    }

    claim.projected_cut.verify()?;
    validate_public_query_against_cut(&claim.public_query, &claim.projected_cut)?;
    verify_public_receipt_bindings(
        &claim.public_receipt,
        &claim.projected_cut,
        &claim.public_query,
    )?;

    let (replayed_exec_rows, expected_receipt) =
        execute_on_projected_cut(&claim.projected_cut, &claim.public_query, exec_budget)?;
    verify_derivation_receipt(&claim.public_receipt, &replayed_exec_rows)?;

    if claim.public_receipt.derivation_digest != expected_receipt.derivation_digest
        || claim.public_receipt.result_digest != expected_receipt.result_digest
        || claim.public_receipt.lineage_refs != expected_receipt.lineage_refs
    {
        return Err(ProjectionError::VerificationFailed {
            detail: "public derivation receipt disagrees with independent replay over projectedCut"
                .to_owned(),
        });
    }

    let replayed_rows = convert_exec_rows_to_projected(&replayed_exec_rows, &claim.projected_cut)?;
    if replayed_rows != claim.recomputed_rows {
        return Err(ProjectionError::VerificationFailed {
            detail: "embedded recomputedRows disagree with independent replay output".to_owned(),
        });
    }

    let expected_claim_digest = compute_projected_claim_digest(
        claim.publication_kind,
        &claim.projected_cut,
        &claim.public_query,
        &claim.public_receipt,
        &claim.recomputed_rows,
    )?;
    if claim.claim_digest != expected_claim_digest {
        return Err(ProjectionError::VerificationFailed {
            detail: "claimDigest mismatch".to_owned(),
        });
    }

    Ok(IndependentReplayReport {
        claim_digest: claim.claim_digest.clone(),
        projected_cut_digest: claim.projected_cut.projected_cut_digest.clone(),
        public_catalog_digest: claim.projected_cut.public_catalog_digest.clone(),
        public_derivation_digest: claim.public_receipt.derivation_digest.clone(),
        public_result_digest: claim.public_receipt.result_digest.clone(),
        projected_bytes_digest,
        publication_kind: claim.publication_kind,
        has_parent_reference: claim.projected_cut.authorized_parent.is_some(),
        replayed_rows,
        lineage_refs: claim.public_receipt.lineage_refs.clone(),
    })
}

pub(crate) fn validate_public_query_against_cut(
    query: &QueryIr,
    cut: &ProjectedAggregateCut,
) -> Result<(), ProjectionError> {
    validate_ir(query).map_err(|err| ProjectionError::InvalidPublicQuery {
        detail: err.to_string(),
    })?;
    let declared_columns: BTreeSet<&str> = cut
        .columns
        .iter()
        .map(|c| c.public_label.as_str())
        .collect();
    let _ = validate_node_against_cut(&query.root, &cut.public_relation, &declared_columns)?;
    Ok(())
}

fn validate_node_against_cut(
    node: &QueryNode,
    expected_relation: &str,
    declared_columns: &BTreeSet<&str>,
) -> Result<BTreeSet<String>, ProjectionError> {
    match node {
        QueryNode::Scan { relation } => {
            if relation.name != expected_relation {
                return Err(ProjectionError::InvalidPublicQuery {
                    detail: format!(
                        "public replay query scans {:?}, but projected cut only defines {:?}",
                        relation.name, expected_relation
                    ),
                });
            }
            if relation.schema_digest.is_some() {
                return Err(ProjectionError::InvalidPublicQuery {
                    detail: "public replay scan must not embed an external/private schemaDigest"
                        .to_owned(),
                });
            }
            Ok(declared_columns.iter().map(|s| (*s).to_owned()).collect())
        }
        QueryNode::Filter { input, predicate } => {
            let scope = validate_node_against_cut(input, expected_relation, declared_columns)?;
            validate_expr_fields(predicate, &scope)?;
            Ok(scope)
        }
        QueryNode::Project { input, fields } => {
            let scope = validate_node_against_cut(input, expected_relation, declared_columns)?;
            let mut out = BTreeSet::new();
            for f in fields {
                validate_expr_fields(&f.expr, &scope)?;
                out.insert(f.alias.clone());
            }
            Ok(out)
        }
        QueryNode::Sort { input, keys } => {
            let scope = validate_node_against_cut(input, expected_relation, declared_columns)?;
            for k in keys {
                validate_expr_fields(&k.expr, &scope)?;
            }
            Ok(scope)
        }
        QueryNode::Limit { input, .. } => {
            validate_node_against_cut(input, expected_relation, declared_columns)
        }
        QueryNode::Group {
            input,
            keys,
            measures,
        } => {
            let scope = validate_node_against_cut(input, expected_relation, declared_columns)?;
            let mut out = BTreeSet::new();
            for k in keys {
                validate_expr_fields(&k.expr, &scope)?;
                out.insert(k.alias.clone());
            }
            for m in measures {
                if let Some(expr) = &m.expr {
                    validate_expr_fields(expr, &scope)?;
                }
                out.insert(m.alias.clone());
            }
            Ok(out)
        }
    }
}

fn validate_expr_fields(expr: &Expr, scope: &BTreeSet<String>) -> Result<(), ProjectionError> {
    match expr {
        Expr::Field { field_id, .. } => {
            if !scope.contains(field_id) {
                return Err(ProjectionError::InvalidPublicQuery {
                    detail: format!("public replay query references undeclared field {field_id:?}"),
                });
            }
            Ok(())
        }
        Expr::Literal { .. } | Expr::AggregateRef { .. } => Ok(()),
        Expr::Compare { left, right, .. } => {
            validate_expr_fields(left, scope)?;
            validate_expr_fields(right, scope)
        }
        Expr::Boolean { args, .. } => {
            for arg in args {
                validate_expr_fields(arg, scope)?;
            }
            Ok(())
        }
        Expr::IsNull { input, .. } | Expr::Like { input, .. } => validate_expr_fields(input, scope),
        Expr::In { input, values, .. } => {
            validate_expr_fields(input, scope)?;
            for v in values {
                validate_expr_fields(v, scope)?;
            }
            Ok(())
        }
    }
}

fn execute_on_projected_cut(
    cut: &ProjectedAggregateCut,
    query: &QueryIr,
    exec_budget: ExactBudget,
) -> Result<(Vec<Row>, DerivationReceipt), ProjectionError> {
    let mut provider = InMemoryCutProvider::new();
    let mut cut_rows = Vec::with_capacity(cut.cells.len());
    for cell in &cut.cells {
        let mut fields = BTreeMap::new();
        for (k, v) in &cell.public_labels {
            fields.insert(k.clone(), v.to_exec_value(exec_budget)?);
        }
        for (k, v) in &cell.aggregate_values {
            fields.insert(k.clone(), v.to_exec_value(exec_budget)?);
        }
        cut_rows.push(Row::with_evidence(fields, vec![cell.cell_ref.clone()]));
    }
    provider.insert(&cut.projected_cut_digest, &cut.public_relation, cut_rows);

    let query_ir_digest =
        query_ir_digest_hex(query).map_err(|err| ProjectionError::InvalidPublicQuery {
            detail: err.to_string(),
        })?;
    let plan = AdmittedPlan {
        query_ir_digest,
        cut_digest: cut.projected_cut_digest.clone(),
        catalog_digest: cut.public_catalog_digest.clone(),
        obligations: Vec::new(),
    };
    let exec_ctx = ExecContext::with_scopes([cut.public_relation.as_str()]);
    let rows = execute_with_budget(&plan, query, &provider, &exec_ctx, exec_budget)?;
    let metadata = canonical_projection_metadata();
    let receipt = emit_derivation_receipt(&plan, query, &exec_ctx, &rows, metadata)?;
    verify_derivation_receipt(&receipt, &rows)?;
    Ok((rows, receipt))
}

fn verify_public_receipt_bindings(
    receipt: &DerivationReceipt,
    cut: &ProjectedAggregateCut,
    query: &QueryIr,
) -> Result<(), ProjectionError> {
    let expected_query_digest =
        query_ir_digest_hex(query).map_err(|err| ProjectionError::InvalidPublicQuery {
            detail: err.to_string(),
        })?;
    if receipt.cut_digest != cut.projected_cut_digest {
        return Err(ProjectionError::VerificationFailed {
            detail: "publicReceipt.cutDigest does not match projectedCut.projectedCutDigest"
                .to_owned(),
        });
    }
    if receipt.catalog_digest != cut.public_catalog_digest {
        return Err(ProjectionError::VerificationFailed {
            detail: "publicReceipt.catalogDigest does not match projectedCut.publicCatalogDigest"
                .to_owned(),
        });
    }
    if receipt.query_ir_digest != expected_query_digest {
        return Err(ProjectionError::VerificationFailed {
            detail: "publicReceipt.queryIrDigest does not match publicQuery".to_owned(),
        });
    }
    if receipt.authorized_scope != vec![cut.public_relation.clone()] {
        return Err(ProjectionError::VerificationFailed {
            detail: "publicReceipt.authorizedScope must match [projectedCut.publicRelation]"
                .to_owned(),
        });
    }
    let valid_cell_refs = cut.cell_ref_set();
    for lineage_ref in &receipt.lineage_refs {
        if !lineage_ref.starts_with(PUBLIC_CELL_REF_PREFIX)
            || !valid_cell_refs.contains(lineage_ref.as_str())
        {
            return Err(ProjectionError::VerificationFailed {
                detail: format!(
                    "publicReceipt.lineageRefs contains non-projected or foreign lineage reference {lineage_ref:?}"
                ),
            });
        }
    }
    Ok(())
}

fn convert_exec_rows_to_projected(
    rows: &[Row],
    cut: &ProjectedAggregateCut,
) -> Result<Vec<ProjectedRow>, ProjectionError> {
    let valid_cell_refs = cut.cell_ref_set();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut fields = BTreeMap::new();
        for (k, v) in &row.fields {
            fields.insert(k.clone(), ProjectedScalar::from_exec_value(v)?);
        }
        let unique_refs: BTreeSet<String> = row.evidence_refs.iter().cloned().collect();
        let mut public_cell_refs = Vec::with_capacity(unique_refs.len());
        for r in unique_refs {
            if !r.starts_with(PUBLIC_CELL_REF_PREFIX) || !valid_cell_refs.contains(r.as_str()) {
                return Err(ProjectionError::VerificationFailed {
                    detail: format!("recomputed row carried non-projected lineage reference {r:?}"),
                });
            }
            public_cell_refs.push(r);
        }
        out.push(ProjectedRow {
            fields,
            public_cell_refs,
        });
    }
    Ok(out)
}

fn compute_projected_claim_digest(
    publication_kind: ProjectedPublicationKind,
    projected_cut: &ProjectedAggregateCut,
    public_query: &QueryIr,
    public_receipt: &DerivationReceipt,
    recomputed_rows: &[ProjectedRow],
) -> Result<String, ProjectionError> {
    let payload = json!({
        "projectedCut": projected_cut,
        "publicQuery": public_query,
        "publicReceipt": public_receipt,
        "publicationKind": publication_kind,
        "recomputedRows": recomputed_rows,
        "version": PROJECTED_CLAIM_VERSION,
    });
    Ok(domain_digest_hex(PROJECTED_CLAIM_DOMAIN, &payload)?)
}

fn canonical_projection_metadata() -> ExecutionMetadata {
    ExecutionMetadata {
        invocation_id: CANONICAL_PROJECTION_INVOCATION_ID.to_owned(),
        physical_plan_id: CANONICAL_PROJECTION_PHYSICAL_PLAN_ID.to_owned(),
        elapsed_ms: 0,
        cache_hit: false,
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
