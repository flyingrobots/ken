//! Cut-bound segment content adapter port and deterministic in-memory store (`F06`).
//!
//! This module owns serving content-digest-verified rows restricted to an atomic
//! partition cell for overlap content-agreement checking and cut-bound plan inspection,
//! refusing cut mismatches and tampered segment payloads.

use std::collections::BTreeMap;

use ken_canon::{canonicalize_value_jcs, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::containment::error::ContainmentError;
use crate::containment::partition::{AtomicCell, evaluate_atomic_cell};
use crate::containment::solver::CoveragePlanProposal;
use crate::domain::evaluate_population_domain;
use crate::evidence::limits::EvidenceLimits;
use crate::evidence::subject::{validate_digest_hex, validate_identifier};
use crate::evidence::{CanonicalValue, CompletenessKind, EvidenceSubject, PopulationDomain};

/// Canonical digest domain for cut-bound segment row sets (`ken.segment-rows/v1`).
pub const SEGMENT_ROWS_DOMAIN: &str = "ken.segment-rows/v1";

/// One typed row stored inside a resolved coverage segment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SegmentRow {
    /// Typed column values keyed by UTF-8 field identifier.
    pub values: BTreeMap<String, CanonicalValue>,
}

impl SegmentRow {
    /// Projects this row to `projected_fields` (sorted by UTF-8 key) and returns its
    /// canonical RFC 8785 JCS wire bytes for deterministic multiset comparison.
    ///
    /// # Errors
    ///
    /// Returns [`ContainmentError`] if any scalar value fails canonical wire serialization.
    pub fn canonical_projected_jcs_bytes(
        &self,
        projected_fields: &[String],
    ) -> Result<Vec<u8>, ContainmentError> {
        let mut obj = Map::new();
        for field_id in projected_fields {
            let val = self
                .values
                .get(field_id)
                .cloned()
                .unwrap_or(CanonicalValue::Null);
            let wire = val.to_wire_json(field_id)?;
            obj.insert(field_id.clone(), wire);
        }
        Ok(canonicalize_value_jcs(&Value::Object(obj))?)
    }

    /// Serializes all fields of this row to canonical JCS wire JSON value.
    fn to_canonical_value(&self) -> Result<Value, ContainmentError> {
        let mut obj = Map::new();
        for (field_id, val) in &self.values {
            let wire = val.to_wire_json(field_id)?;
            obj.insert(field_id.clone(), wire);
        }
        Ok(Value::Object(obj))
    }
}

/// Computes the canonical `ken.segment-rows/v1` SHA-256 digest and JCS byte length of a
/// row multiset (order-independent over rows).
///
/// # Errors
///
/// Returns [`ContainmentError`] if any scalar fails canonical serialization.
pub fn canonical_segment_rows_digest_hex(
    rows: &[SegmentRow],
) -> Result<(String, u64), ContainmentError> {
    let mut keyed: Vec<(Vec<u8>, Value)> = Vec::with_capacity(rows.len());
    for row in rows {
        let val = row.to_canonical_value()?;
        let bytes = canonicalize_value_jcs(&val)?;
        keyed.push((bytes, val));
    }
    keyed.sort_by(|(a, _), (b, _)| a.cmp(b));
    let array = Value::Array(keyed.into_iter().map(|(_, v)| v).collect());
    let payload_bytes = canonicalize_value_jcs(&array)?;
    let digest = domain_digest_hex(SEGMENT_ROWS_DOMAIN, &array)?;
    let byte_len =
        u64::try_from(payload_bytes.len()).map_err(|_| ContainmentError::StoreError {
            reason: "segment payload byte length exceeded u64".to_owned(),
        })?;
    Ok((digest, byte_len))
}

/// Query passed to [`SegmentContentAdapter::fetch_cell_rows`] to inspect a segment's rows
/// restricted to a specific cut, content digest, and atomic cell.
#[derive(Debug, Clone, Copy)]
pub struct SegmentContentQuery<'a> {
    /// Expected semantic subject (provider kind, namespace, native cut digest).
    pub subject: &'a EvidenceSubject,
    /// Target segment identifier.
    pub segment_id: &'a str,
    /// Expected lowercase 64-hex content digest from `ContentRef::Local`.
    pub expected_content_digest: &'a str,
    /// Exact atomic cell domain restricting which rows of the segment belong to this cell.
    pub cell_domain: &'a PopulationDomain,
    /// Optional exact [`AtomicCell`] carrying open/discrete cut atoms for precise filtering.
    pub atomic_cell: Option<&'a AtomicCell>,
}

/// Result returned by a [`SegmentContentAdapter`] when fetching cell-restricted rows.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum SegmentContentResult {
    /// Verified rows matching the requested cell, cut, and content digest.
    Rows(Vec<SegmentRow>),
    /// Segment bytes are not loaded offline (fail-closed for overlaps).
    Unavailable {
        /// Diagnostic detail explaining what was unavailable.
        detail: String,
    },
    /// Adapter is bound to a different `(provider_kind, namespace, native_cut_digest)`.
    CutMismatch {
        /// Expected cut digest from the request.
        expected_cut_digest: String,
        /// Cut digest bound by the adapter.
        bound_cut_digest: String,
    },
    /// Stored segment content digest disagreed with the manifest/witness `content_digest`.
    DigestMismatch {
        /// Expected content digest from the manifest.
        expected_digest: String,
        /// Observed content digest in the store.
        observed_digest: String,
    },
}

/// Port implemented by cut-bound segment stores supplying cell-filtered rows for overlap
/// agreement verification and test/proposal inspection.
pub trait SegmentContentAdapter {
    /// Returns the verified rows of `query.segment_id` falling inside `query.cell_domain`
    /// after checking cut identity and content digest integrity.
    fn fetch_cell_rows(&self, query: &SegmentContentQuery<'_>) -> SegmentContentResult;
}

#[derive(Debug, Clone)]
struct StoredSegment {
    content_digest: String,
    rows: Vec<SegmentRow>,
}

/// Deterministic, cut-bound in-memory [`SegmentContentAdapter`] verifying cut identity and
/// canonical content digests before serving cell-filtered rows.
#[derive(Debug, Clone)]
pub struct CutBoundSegmentStore {
    provider_kind: String,
    namespace: String,
    native_cut_digest: String,
    segments: BTreeMap<String, StoredSegment>,
}

impl CutBoundSegmentStore {
    /// Creates a new store permanently bound to `(provider_kind, namespace, native_cut_digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`ContainmentError`] if any identifier is empty or `native_cut_digest` is not 64-hex.
    pub fn new(
        provider_kind: impl Into<String>,
        namespace: impl Into<String>,
        native_cut_digest: impl Into<String>,
    ) -> Result<Self, ContainmentError> {
        let provider_kind = provider_kind.into();
        let namespace = namespace.into();
        let native_cut_digest = native_cut_digest.into();
        validate_identifier(
            &provider_kind,
            "store.providerKind",
            &EvidenceLimits::DEFAULT,
        )?;
        validate_identifier(&namespace, "store.namespace", &EvidenceLimits::DEFAULT)?;
        validate_digest_hex(&native_cut_digest, "store.nativeCutDigest")?;
        Ok(Self {
            provider_kind,
            namespace,
            native_cut_digest,
            segments: BTreeMap::new(),
        })
    }

    /// Returns the pinned native cut digest bound by this store.
    #[must_use]
    pub fn native_cut_digest(&self) -> &str {
        &self.native_cut_digest
    }

    /// Registers `rows` for `segment_id`, computing and returning `(content_digest, byte_length)`.
    ///
    /// # Errors
    ///
    /// Returns [`ContainmentError`] if `segment_id` is empty, already registered, or rows fail
    /// canonical wire encoding.
    pub fn register_segment_rows(
        &mut self,
        segment_id: impl Into<String>,
        rows: Vec<SegmentRow>,
    ) -> Result<(String, u64), ContainmentError> {
        let segment_id = segment_id.into();
        validate_identifier(&segment_id, "store.segmentId", &EvidenceLimits::DEFAULT)?;
        if self.segments.contains_key(&segment_id) {
            return Err(ContainmentError::StoreError {
                reason: format!("duplicate segment registration for {segment_id:?}"),
            });
        }
        let (content_digest, byte_length) = canonical_segment_rows_digest_hex(&rows)?;
        self.segments.insert(
            segment_id,
            StoredSegment {
                content_digest: content_digest.clone(),
                rows,
            },
        );
        Ok((content_digest, byte_length))
    }

    /// Registers `rows` for `segment_id` under an externally computed content digest
    /// (for example, `ReconstructedCoverage::segment_content_digest` from `ken-history`).
    ///
    /// # Errors
    ///
    /// Returns [`ContainmentError`] if `segment_id` is invalid/duplicate or `content_digest`
    /// is not lowercase 64-hex.
    pub fn register_verified_segment(
        &mut self,
        segment_id: impl Into<String>,
        content_digest: impl Into<String>,
        rows: Vec<SegmentRow>,
    ) -> Result<(), ContainmentError> {
        let segment_id = segment_id.into();
        let content_digest = content_digest.into();
        validate_identifier(&segment_id, "store.segmentId", &EvidenceLimits::DEFAULT)?;
        validate_digest_hex(&content_digest, "store.contentDigest")?;
        if self.segments.contains_key(&segment_id) {
            return Err(ContainmentError::StoreError {
                reason: format!("duplicate segment registration for {segment_id:?}"),
            });
        }
        self.segments.insert(
            segment_id,
            StoredSegment {
                content_digest,
                rows,
            },
        );
        Ok(())
    }
}

impl SegmentContentAdapter for CutBoundSegmentStore {
    fn fetch_cell_rows(&self, query: &SegmentContentQuery<'_>) -> SegmentContentResult {
        if query.subject.provider_kind != self.provider_kind
            || query.subject.namespace != self.namespace
            || query.subject.native_cut_digest != self.native_cut_digest
        {
            return SegmentContentResult::CutMismatch {
                expected_cut_digest: query.subject.native_cut_digest.clone(),
                bound_cut_digest: self.native_cut_digest.clone(),
            };
        }
        let Some(stored) = self.segments.get(query.segment_id) else {
            return SegmentContentResult::Unavailable {
                detail: format!(
                    "segment {:?} is not loaded in cut-bound store",
                    query.segment_id
                ),
            };
        };
        if stored.content_digest != query.expected_content_digest {
            return SegmentContentResult::DigestMismatch {
                expected_digest: query.expected_content_digest.to_owned(),
                observed_digest: stored.content_digest.clone(),
            };
        }

        let filtered: Vec<SegmentRow> = stored
            .rows
            .iter()
            .filter(|row| match query.atomic_cell {
                Some(cell) => evaluate_atomic_cell(&row.values, cell),
                None => evaluate_population_domain(&row.values, query.cell_domain),
            })
            .cloned()
            .collect();
        SegmentContentResult::Rows(filtered)
    }
}

/// Evaluates the exact disjoint row bag supplied by an `Established` [`CoveragePlanProposal`]
/// for `requirement_id` via a cut-bound [`SegmentContentAdapter`].
///
/// Each assigned atomic cell is read from its single canonical supplier exactly once, so
/// deduplicated overlaps never double-count rows.
///
/// # Errors
///
/// Returns [`ContainmentError`] if `requirement_id` is absent from `proposal`, if the adapter
/// reports a cut mismatch, digest mismatch, or unavailable segment, or if an
/// `EmptyCompleteRange` supplier yields non-empty rows.
pub fn evaluate_proposal_rows(
    proposal: &CoveragePlanProposal,
    requirement_id: &str,
    adapter: &dyn SegmentContentAdapter,
) -> Result<Vec<SegmentRow>, ContainmentError> {
    let Some(plan) = proposal
        .requirement_plans()
        .iter()
        .find(|p| p.requirement_id() == requirement_id)
    else {
        return Err(ContainmentError::EvaluationFailed {
            segment_id: "<none>".to_owned(),
            reason: format!("requirement {requirement_id:?} not present in plan proposal"),
        });
    };

    let mut out = Vec::new();
    for assignment in plan.assignments() {
        let query = SegmentContentQuery {
            subject: proposal.subject(),
            segment_id: assignment.supplier_segment_id(),
            expected_content_digest: assignment.supplier_content_digest(),
            cell_domain: assignment.cell_domain(),
            atomic_cell: Some(assignment.atomic_cell()),
        };
        match adapter.fetch_cell_rows(&query) {
            SegmentContentResult::Rows(rows) => {
                if assignment.supplier_completeness_kind() == CompletenessKind::EmptyCompleteRange
                    && !rows.is_empty()
                {
                    return Err(ContainmentError::EvaluationFailed {
                        segment_id: assignment.supplier_segment_id().to_owned(),
                        reason: format!("EmptyCompleteRange supplier yielded {} rows", rows.len()),
                    });
                }
                out.extend(rows);
            }
            SegmentContentResult::Unavailable { detail } => {
                return Err(ContainmentError::EvaluationFailed {
                    segment_id: assignment.supplier_segment_id().to_owned(),
                    reason: format!("segment content unavailable: {detail}"),
                });
            }
            SegmentContentResult::CutMismatch {
                expected_cut_digest,
                bound_cut_digest,
            } => {
                return Err(ContainmentError::EvaluationFailed {
                    segment_id: assignment.supplier_segment_id().to_owned(),
                    reason: format!(
                        "cut mismatch: proposal expects {expected_cut_digest}, adapter bound to {bound_cut_digest}"
                    ),
                });
            }
            SegmentContentResult::DigestMismatch {
                expected_digest,
                observed_digest,
            } => {
                return Err(ContainmentError::EvaluationFailed {
                    segment_id: assignment.supplier_segment_id().to_owned(),
                    reason: format!(
                        "content digest mismatch: expected {expected_digest}, observed {observed_digest}"
                    ),
                });
            }
        }
    }
    Ok(out)
}
