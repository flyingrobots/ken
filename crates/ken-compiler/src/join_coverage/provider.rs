//! Cut-bound join evidence provider port ([`JoinEvidenceProvider`]), deterministic
//! in-memory store ([`CutBoundJoinProvider`]), and counting spy wrapper
//! ([`CountingJoinProvider`]) (`RFC-11` §J04).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::containment::SegmentRow;
use crate::evidence::limits::EvidenceLimits;
use crate::evidence::subject::{validate_digest_hex, validate_identifier};
use crate::ir::{Layer, SemanticType};
use crate::ir_v2::JoinSide;
use crate::join_coverage::demand::extract_key_tuple;
use crate::join_coverage::error::{JoinCoverageError, JoinProviderError};
use crate::join_coverage::record::{JoinKeyTuple, JoinSubjectBinding};
use crate::trust::UtcTimestamp;

/// Scan granularity requested by the authorized evidence producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinProviderScanMode {
    /// Scan the complete Silver relation at the bound cut.
    FullRelation,
    /// Scan only right-side rows whose non-null ordered key tuple lies in `keys`.
    KeyScoped {
        /// Ordered right-side key column specs `(field_id, semantic_type)`.
        key_specs: Vec<(String, SemanticType)>,
        /// Demanded non-null key tuples `K`.
        keys: BTreeSet<JoinKeyTuple>,
    },
}

/// Complete cut-, namespace-, branch-, and authorization-bound scan request sent to
/// [`JoinEvidenceProvider::scan_relation`].
#[derive(Debug, Clone, Copy)]
pub struct JoinProviderScanRequest<'a> {
    /// Expected subject binding (relation, layer, provider, namespace, cut, timestamp, resolver, branch).
    pub subject: &'a JoinSubjectBinding,
    /// Authorized relation names permitted for scanning.
    pub authorized_relations: &'a BTreeSet<String>,
    /// Full-relation or key-scoped scan mode.
    pub mode: &'a JoinProviderScanMode,
    /// Maximum rows allowed to be visited and returned by this scan.
    pub max_rows: usize,
    /// Cooperative cancellation flag checked before and during scanning.
    pub cancelled: &'a AtomicBool,
}

/// Port implemented by provider adapters serving Silver relation rows to the
/// independently authorized evidence producer (`RFC-11` §J04).
///
/// Offline admission ([`crate::join_coverage::admit_join_checked`]) NEVER accepts a
/// `JoinEvidenceProvider`, guaranteeing zero implicit source access on admission.
pub trait JoinEvidenceProvider {
    /// Scans the Silver relation named by `request.subject` after enforcing cancellation,
    /// scope authorization, subject alignment, and row budgets.
    ///
    /// # Errors
    ///
    /// Returns [`JoinProviderError`] on cancellation, unauthorized scope, subject mismatch,
    /// unavailable history, or row budget exceedance.
    fn scan_relation(
        &self,
        request: &JoinProviderScanRequest<'_>,
    ) -> Result<Vec<SegmentRow>, JoinProviderError>;
}

/// Deterministic, cut-, namespace-, resolver-, and branch-bound in-memory
/// [`JoinEvidenceProvider`] for testing and offline evidence production.
#[derive(Debug, Clone)]
pub struct CutBoundJoinProvider {
    provider_kind: String,
    namespace: String,
    native_cut_digest: String,
    cut_timestamp: UtcTimestamp,
    resolver_version: String,
    branch_id: String,
    relations: BTreeMap<String, Vec<SegmentRow>>,
}

impl CutBoundJoinProvider {
    /// Creates a provider permanently pinned to one `(provider, namespace, cut, timestamp, resolver, branch)`.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError`] if any identifier is invalid or `native_cut_digest` is not 64-hex.
    pub fn new(
        provider_kind: impl Into<String>,
        namespace: impl Into<String>,
        native_cut_digest: impl Into<String>,
        cut_timestamp: UtcTimestamp,
        resolver_version: impl Into<String>,
        branch_id: impl Into<String>,
    ) -> Result<Self, JoinCoverageError> {
        let provider_kind = provider_kind.into();
        let namespace = namespace.into();
        let native_cut_digest = native_cut_digest.into();
        let resolver_version = resolver_version.into();
        let branch_id = branch_id.into();
        let limits = &EvidenceLimits::DEFAULT;
        validate_identifier(&provider_kind, "provider.providerKind", limits)?;
        validate_identifier(&namespace, "provider.namespace", limits)?;
        validate_digest_hex(&native_cut_digest, "provider.nativeCutDigest")?;
        validate_identifier(&resolver_version, "provider.resolverVersion", limits)?;
        validate_identifier(&branch_id, "provider.branchId", limits)?;
        Ok(Self {
            provider_kind,
            namespace,
            native_cut_digest,
            cut_timestamp,
            resolver_version,
            branch_id,
            relations: BTreeMap::new(),
        })
    }

    /// Registers complete Silver rows for `relation`.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError`] if `relation` is empty or contains NUL bytes.
    pub fn insert_relation(
        &mut self,
        relation: impl Into<String>,
        rows: Vec<SegmentRow>,
    ) -> Result<(), JoinCoverageError> {
        let relation = relation.into();
        validate_identifier(&relation, "provider.relation", &EvidenceLimits::DEFAULT)?;
        self.relations.insert(relation, rows);
        Ok(())
    }

    fn verify_subject(&self, subject: &JoinSubjectBinding) -> Result<(), JoinProviderError> {
        if subject.layer != Layer::Silver {
            return Err(JoinProviderError::SubjectMismatch {
                field: "layer",
                expected: "silver".to_owned(),
                observed: format!("{:?}", subject.layer),
            });
        }
        check_eq("providerKind", &subject.provider_kind, &self.provider_kind)?;
        check_eq("namespace", &subject.namespace, &self.namespace)?;
        check_eq(
            "nativeCutDigest",
            &subject.native_cut_digest,
            &self.native_cut_digest,
        )?;
        check_eq(
            "cutTimestamp",
            &subject.cut_timestamp.to_canonical_string(),
            &self.cut_timestamp.to_canonical_string(),
        )?;
        check_eq(
            "resolverVersion",
            &subject.resolver_version,
            &self.resolver_version,
        )?;
        check_eq("branchId", &subject.branch_id, &self.branch_id)?;
        Ok(())
    }
}

impl JoinEvidenceProvider for CutBoundJoinProvider {
    fn scan_relation(
        &self,
        request: &JoinProviderScanRequest<'_>,
    ) -> Result<Vec<SegmentRow>, JoinProviderError> {
        if request.cancelled.load(Ordering::SeqCst) {
            return Err(JoinProviderError::Cancelled);
        }
        if !request
            .authorized_relations
            .contains(&request.subject.relation)
        {
            return Err(JoinProviderError::UnauthorizedScope {
                relation: request.subject.relation.clone(),
            });
        }
        self.verify_subject(request.subject)?;

        let Some(rows) = self.relations.get(&request.subject.relation) else {
            return Err(JoinProviderError::HistoryUnavailable {
                relation: request.subject.relation.clone(),
                cut_digest: request.subject.native_cut_digest.clone(),
            });
        };

        let mut out = Vec::new();
        for (idx, row) in rows.iter().enumerate() {
            if request.cancelled.load(Ordering::SeqCst) {
                return Err(JoinProviderError::Cancelled);
            }
            if idx >= request.max_rows {
                return Err(JoinProviderError::RowLimitExceeded {
                    relation: request.subject.relation.clone(),
                    observed: idx.saturating_add(1),
                    max: request.max_rows,
                });
            }
            let include = match request.mode {
                JoinProviderScanMode::FullRelation => true,
                JoinProviderScanMode::KeyScoped { key_specs, keys } => {
                    match extract_key_tuple(
                        row,
                        key_specs,
                        JoinSide::Right,
                        &request.subject.relation,
                        idx,
                    ) {
                        Ok(Some(tuple)) => keys.contains(&tuple),
                        Ok(None) => false,
                        Err(_) => {
                            return Err(JoinProviderError::HistoryUnavailable {
                                relation: request.subject.relation.clone(),
                                cut_digest: request.subject.native_cut_digest.clone(),
                            });
                        }
                    }
                }
            };
            if include {
                if out.len() >= request.max_rows {
                    return Err(JoinProviderError::RowLimitExceeded {
                        relation: request.subject.relation.clone(),
                        observed: out.len().saturating_add(1),
                        max: request.max_rows,
                    });
                }
                out.push(row.clone());
            }
        }
        Ok(out)
    }
}

/// Recorded scan event captured by [`CountingJoinProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinProviderScanEvent {
    /// Target Silver relation scanned.
    pub relation: String,
    /// Native cut digest requested.
    pub native_cut_digest: String,
    /// `true` when key-scoped lookup was requested, `false` for full scan.
    pub key_scoped: bool,
    /// Number of rows returned on success (`None` on error).
    pub rows_returned: Option<usize>,
}

/// Counting spy wrapper over any [`JoinEvidenceProvider`] recording every attempted scan
/// for deterministic scan-count verification (`RFC-11` §J04).
pub struct CountingJoinProvider<'a> {
    inner: &'a dyn JoinEvidenceProvider,
    events: Mutex<Vec<JoinProviderScanEvent>>,
}

impl<'a> CountingJoinProvider<'a> {
    /// Wraps `inner` with an empty scan log.
    #[must_use]
    pub const fn new(inner: &'a dyn JoinEvidenceProvider) -> Self {
        Self {
            inner,
            events: Mutex::new(Vec::new()),
        }
    }

    /// Returns total number of attempted provider scans across all relations.
    #[must_use]
    pub fn total_scans(&self) -> usize {
        self.events.lock().map_or(0, |g| g.len())
    }

    /// Returns number of attempted provider scans targeting `relation`.
    #[must_use]
    pub fn scans_for(&self, relation: &str) -> usize {
        self.events
            .lock()
            .map_or(0, |g| g.iter().filter(|e| e.relation == relation).count())
    }

    /// Returns a snapshot of all recorded scan events in invocation order.
    #[must_use]
    pub fn events(&self) -> Vec<JoinProviderScanEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl JoinEvidenceProvider for CountingJoinProvider<'_> {
    fn scan_relation(
        &self,
        request: &JoinProviderScanRequest<'_>,
    ) -> Result<Vec<SegmentRow>, JoinProviderError> {
        let result = self.inner.scan_relation(request);
        let event = JoinProviderScanEvent {
            relation: request.subject.relation.clone(),
            native_cut_digest: request.subject.native_cut_digest.clone(),
            key_scoped: matches!(request.mode, JoinProviderScanMode::KeyScoped { .. }),
            rows_returned: result.as_ref().ok().map(Vec::len),
        };
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
        result
    }
}

fn check_eq(field: &'static str, expected: &str, observed: &str) -> Result<(), JoinProviderError> {
    if expected != observed {
        return Err(JoinProviderError::SubjectMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}
