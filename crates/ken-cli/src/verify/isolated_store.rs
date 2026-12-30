//! Structural isolation store and instrumented role-read tracer preventing
//! expected-output entries from ever reaching the replay evaluator (`RFC 13` §4, `PR05`, `T09`).

use std::collections::{BTreeMap, BTreeSet};

use ken_bundle::{BundleRoleV2, EntryAvailabilityV2, EntryResolutionV2, PortableBundleV2};
use ken_canon::decode_strict_json;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::verify::VerifyError;
use crate::verify::wire::EXPECTED_RESULT_VERSION;

/// Single audited read attempt recorded by [`InstrumentedInputReader`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatorReadEvent {
    /// Logical bundle role requested by the evaluator.
    pub role: BundleRoleV2,
    /// Relative bundle path accessed (empty on refused role-level attempts).
    pub path: String,
    /// Exact byte length supplied (`0` on refused attempts).
    pub byte_len: usize,
    /// SHA-256 hex digest of the supplied bytes (empty on refused attempts).
    pub sha256: String,
    /// `true` iff the role was an allowed evaluator input role.
    pub allowed: bool,
}

/// Complete audit trace of every bundle read performed during isolated evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatorAccessTrace {
    /// Count of permitted evaluator reads keyed by canonical role name.
    pub reads_by_role: BTreeMap<String, usize>,
    /// Total permitted reads of any expected-output role (MUST always be `0`).
    pub expected_output_read_count: usize,
    /// Total refused attempts to request a withheld or non-input role.
    pub forbidden_attempt_count: usize,
    /// Ordered sequence of every evaluator read event.
    pub events: Vec<EvaluatorReadEvent>,
}

/// Single verified input blob admitted into [`IsolatedEvaluatorInputStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedInputEntry {
    /// Permitted evaluator input role.
    pub role: BundleRoleV2,
    /// Safe relative bundle path.
    pub path: String,
    /// Verified lowercase 64-hex SHA-256 digest.
    pub sha256: String,
    /// Exact verified raw bytes.
    pub bytes: Vec<u8>,
}

/// Returns `true` iff `role` is permitted inside the isolated replay evaluator's
/// read surface.
///
/// Strictly excludes every expected commitment (`ExpectedResult`, `ExpectedLineage`,
/// `ExpectedExplanation`, `BaselineReceipt`, `BranchReceipt`, `CoverageDecision`),
/// as well as `TrustSnapshot` (historical trust is checked separately outside replay),
/// `ParentManifest`, and `Auxiliary`.
#[must_use]
pub const fn is_replay_evaluator_role(role: BundleRoleV2) -> bool {
    matches!(
        role,
        BundleRoleV2::Query
            | BundleRoleV2::BaseCatalog
            | BundleRoleV2::EvidenceCatalog
            | BundleRoleV2::NumericProfile
            | BundleRoleV2::ExecutionProfile
            | BundleRoleV2::ResolutionProfile
            | BundleRoleV2::CoverageManifest
            | BundleRoleV2::PinnedInput
            | BundleRoleV2::AssertionOverlay
            | BundleRoleV2::BaselineInput
    )
}

/// Physically isolated store holding ONLY verified evaluator input entries from a
/// [`PortableBundleV2`].
///
/// All expected-output commitments (`ExpectedResult`, `ExpectedLineage`,
/// `ExpectedExplanation`, `BaselineReceipt`, `BranchReceipt`, `CoverageDecision`)
/// and historical trust snapshots are physically absent from this struct so no
/// evaluator code path can read them.
#[derive(Debug, Clone)]
pub struct IsolatedEvaluatorInputStore {
    entries_by_role: BTreeMap<BundleRoleV2, Vec<IsolatedInputEntry>>,
}

impl IsolatedEvaluatorInputStore {
    /// Constructs a physically isolated input store from a verified [`PortableBundleV2`],
    /// stripping all withheld expected-output roles and rejecting circular expected-answer
    /// smuggling inside `PinnedInput` or `BaselineInput`.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError::CircularInputSmuggling`] if an input entry carries an
    /// expected commitment wire payload or duplicates a withheld expected-output digest.
    pub fn from_verified_bundle(bundle: &PortableBundleV2) -> Result<Self, VerifyError> {
        let mut expected_digests = BTreeSet::new();
        for entry in &bundle.manifest.entries {
            if entry.role.is_expected_commitment() && entry.size_bytes > 0 {
                expected_digests.insert(entry.sha256.as_str());
            }
        }

        let mut entries_by_role: BTreeMap<BundleRoleV2, Vec<IsolatedInputEntry>> = BTreeMap::new();
        for entry in &bundle.manifest.entries {
            if !is_replay_evaluator_role(entry.role) {
                continue;
            }
            if !matches!(entry.availability, EntryAvailabilityV2::Embedded) {
                continue;
            }
            let Some(EntryResolutionV2::Embedded { bytes, .. }) = bundle.resolve_path(&entry.path)
            else {
                continue;
            };
            if matches!(
                entry.role,
                BundleRoleV2::PinnedInput | BundleRoleV2::BaselineInput
            ) {
                check_no_circular_smuggling(
                    entry.role,
                    &entry.path,
                    &entry.sha256,
                    bytes,
                    &expected_digests,
                )?;
            }
            entries_by_role
                .entry(entry.role)
                .or_default()
                .push(IsolatedInputEntry {
                    role: entry.role,
                    path: entry.path.clone(),
                    sha256: entry.sha256.clone(),
                    bytes: bytes.to_vec(),
                });
        }

        Ok(Self { entries_by_role })
    }

    /// Creates an [`InstrumentedInputReader`] borrowing this isolated store.
    #[must_use]
    pub fn reader(&self) -> InstrumentedInputReader<'_> {
        InstrumentedInputReader {
            store: self,
            trace: EvaluatorAccessTrace::default(),
        }
    }
}

/// Instrumented reader given to the isolated replay evaluator.
///
/// Counts every read by dependency role and hard-refuses any attempt to access a
/// withheld expected-output role (`RFC 13` §4, `PR05`).
pub struct InstrumentedInputReader<'a> {
    store: &'a IsolatedEvaluatorInputStore,
    trace: EvaluatorAccessTrace,
}

impl<'a> InstrumentedInputReader<'a> {
    /// Reads the singleton entry for `role`, recording the access in the trace.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError::ForbiddenEvaluatorRoleRead`] if `role` is not a permitted
    /// replay evaluator input role.
    pub fn read_singleton(
        &mut self,
        role: BundleRoleV2,
    ) -> Result<Option<&'a IsolatedInputEntry>, VerifyError> {
        if !is_replay_evaluator_role(role) {
            self.record_forbidden(role);
            return Err(VerifyError::ForbiddenEvaluatorRoleRead { role });
        }
        let Some(entries) = self.store.entries_by_role.get(&role) else {
            return Ok(None);
        };
        let Some(first) = entries.first() else {
            return Ok(None);
        };
        self.record_allowed(first);
        Ok(Some(first))
    }

    /// Reads all entries carrying `role` in canonical order, recording each access in the trace.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError::ForbiddenEvaluatorRoleRead`] if `role` is not a permitted
    /// replay evaluator input role.
    pub fn read_role(
        &mut self,
        role: BundleRoleV2,
    ) -> Result<Vec<&'a IsolatedInputEntry>, VerifyError> {
        if !is_replay_evaluator_role(role) {
            self.record_forbidden(role);
            return Err(VerifyError::ForbiddenEvaluatorRoleRead { role });
        }
        let Some(entries) = self.store.entries_by_role.get(&role) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            self.record_allowed(entry);
            out.push(entry);
        }
        Ok(out)
    }

    /// Borrows the accumulated [`EvaluatorAccessTrace`].
    #[must_use]
    pub const fn trace(&self) -> &EvaluatorAccessTrace {
        &self.trace
    }

    /// Consumes the reader and returns its complete [`EvaluatorAccessTrace`].
    #[must_use]
    pub fn into_trace(self) -> EvaluatorAccessTrace {
        self.trace
    }

    fn record_allowed(&mut self, entry: &IsolatedInputEntry) {
        let key = entry.role.as_str().to_owned();
        let count = self.trace.reads_by_role.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        if entry.role.is_expected_commitment() {
            self.trace.expected_output_read_count =
                self.trace.expected_output_read_count.saturating_add(1);
        }
        self.trace.events.push(EvaluatorReadEvent {
            role: entry.role,
            path: entry.path.clone(),
            byte_len: entry.bytes.len(),
            sha256: entry.sha256.clone(),
            allowed: true,
        });
    }

    fn record_forbidden(&mut self, role: BundleRoleV2) {
        self.trace.forbidden_attempt_count = self.trace.forbidden_attempt_count.saturating_add(1);
        self.trace.events.push(EvaluatorReadEvent {
            role,
            path: String::new(),
            byte_len: 0,
            sha256: String::new(),
            allowed: false,
        });
    }
}

/// Rejects expected-output JSON records or exact withheld commitment blobs smuggled
/// into `PinnedInput` or `BaselineInput` (`PR05` circular-replay guard).
fn check_no_circular_smuggling(
    role: BundleRoleV2,
    path: &str,
    sha256: &str,
    bytes: &[u8],
    expected_digests: &BTreeSet<&str>,
) -> Result<(), VerifyError> {
    if expected_digests.contains(sha256) {
        return Err(VerifyError::CircularInputSmuggling {
            role,
            path: path.to_owned(),
            detail: "input entry content digest matches a withheld expected-commitment entry"
                .to_owned(),
        });
    }
    if let Ok(JsonValue::Object(obj)) = decode_strict_json(bytes) {
        let version_tag = obj
            .get("version")
            .or_else(|| obj.get("format"))
            .and_then(JsonValue::as_str);
        if let Some(tag) = version_tag
            && is_forbidden_expected_wire_tag(tag)
        {
            return Err(VerifyError::CircularInputSmuggling {
                role,
                path: path.to_owned(),
                detail: format!("forbidden expected-commitment wire tag {tag:?} in input role"),
            });
        }
    }
    Ok(())
}

fn is_forbidden_expected_wire_tag(tag: &str) -> bool {
    matches!(
        tag,
        EXPECTED_RESULT_VERSION
            | "ken.branch-lineage/v1"
            | "ken.branch-delta/v1"
            | "ken.branch-receipt/v1"
            | "ken.derivation-receipt/v1"
            | "ken.coverage-decision/v1"
            | "ken.rehearsal-receipt/v1"
    )
}
