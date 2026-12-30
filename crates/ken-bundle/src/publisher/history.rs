//! This module owns the publisher overlap index, protected prior-release history
//! query, and versioned protected snapshot descriptor (`RFC 12` §5, `DC06`, `U05`).
//!
//! **Safe intermediate state:** Missing history, removed ledger partitions,
//! incomplete restores, unexplained history drops, or ambiguous audience
//! separation block release with [`ReleaseVerdict::Review`] (and uniform
//! [`RELEASE_BLOCKED_CODE`] for unprivileged callers), even for a brand-new file
//! name or new policy revision. A resolved [`ProtectedHistorySnapshot`] stays
//! private inside the trusted publisher (deliberately omitting `Serialize`) and
//! feeds downstream `U02`/`U04`/`U08`/`U09` checks without authorizing release on
//! its own.
//!
//! # Examples
//!
//! ```
//! use std::collections::BTreeSet;
//! use ken_bundle::publisher::{
//!     AnalysisLimits, AudienceRecord, ExposureKind, HistoryQueryRequest,
//!     HistoryResolutionOutcome, HistoryWatermarkCheck, LedgerPartition, OverlapIndex,
//!     OverlapIndexSpec, PriorExposureRecord, ProtectedHistoryLedger, ReleaseMode,
//!     SeparationEvidence, WitnessAvailability, resolve_history_snapshot,
//! };
//!
//! let index = OverlapIndex::from_spec(OverlapIndexSpec {
//!     generation: 1,
//!     public_domains: BTreeSet::from(["domain.public".to_owned()]),
//!     audiences: vec![AudienceRecord {
//!         audience_id: "audience.finance.v2".to_owned(),
//!         aliases: BTreeSet::from(["audience.finance.v1".to_owned()]),
//!         composition_domains: BTreeSet::from(["comp.finance.v1".to_owned()]),
//!         collusion_groups: BTreeSet::new(),
//!         policy_namespaces: BTreeSet::from(["ns.finance".to_owned()]),
//!         separation: SeparationEvidence::VerifiedDisjoint {
//!             attestation_id: "att.fin.1".to_owned(),
//!             attested_by: "ken.policy-owner.synthetic/v1".to_owned(),
//!         },
//!     }],
//!     edges: vec![],
//! })?;
//!
//! let mut ledger = ProtectedHistoryLedger::new();
//! ledger.insert_partition(LedgerPartition::empty("domain.public")?)?;
//! let mut fin = LedgerPartition::empty("comp.finance.v1")?;
//! fin.append(PriorExposureRecord {
//!     exposure_id: "exp.1".to_owned(),
//!     domain_id: "comp.finance.v1".to_owned(),
//!     sequence: 1,
//!     decision_id: "dec.1".to_owned(),
//!     audience_id: "audience.finance.v1".to_owned(),
//!     policy_id: "policy.finance".to_owned(),
//!     policy_revision: 1,
//!     mode: ReleaseMode::RestrictedAggregate,
//!     kind: ExposureKind::RestrictedAggregate {
//!         membership_witness_id: "wit.1".to_owned(),
//!     },
//!     artifact_name: "q1.html".to_owned(),
//!     byte_digest: "1".repeat(64),
//!     witness: WitnessAvailability::Present {
//!         witness_digest: "2".repeat(64),
//!     },
//!     release_summary: None,
//! })?;
//! ledger.insert_partition(fin)?;
//!
//! let req = HistoryQueryRequest {
//!     target_audience: "audience.finance.v2".to_owned(),
//!     policy_id: "policy.finance".to_owned(),
//!     policy_revision: 2,
//!     candidate_composition_domain: "comp.finance.v1".to_owned(),
//!     candidate_artifact_name: "q2-new-name.html".to_owned(),
//!     limits: AnalysisLimits {
//!         max_units: 1_000,
//!         max_cells: 64,
//!         max_bytes: 1_048_576,
//!         max_work_steps: 10_000,
//!     },
//!     watermark_check: HistoryWatermarkCheck::LedgerOnly,
//! };
//!
//! let outcome = resolve_history_snapshot(&index, &ledger, &req)?;
//! assert!(matches!(
//!     outcome,
//!     HistoryResolutionOutcome::Resolved(ref snap)
//!         if snap.descriptor().included_exposure_ids().contains("exp.1")
//! ));
//! # Ok::<(), ken_bundle::publisher::HistoryError>(())
//! ```

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

use ken_canon::{CanonError, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use super::authority::{
    HistoryAvailability, OverlapResolution, PublicReleaseStatus, RELEASE_BLOCKED_CODE,
    ReleaseVerdict,
};
use super::classifier::PriorReleaseSummary;
use super::inventory::{SourceFieldRef, StableReference};
use super::policy::{AnalysisLimits, ReleaseMode, ReleasePolicy};

/// Domain separator for canonical publisher overlap-index digests.
pub const OVERLAP_INDEX_DOMAIN: &str = "ken.publisher-overlap-index/v1";

/// Domain separator for canonical protected history snapshot descriptor digests.
pub const HISTORY_SNAPSHOT_DOMAIN: &str = "ken.publisher-history-snapshot/v1";

/// Domain separator for chained ledger domain head digests.
pub const DOMAIN_HEAD_DOMAIN: &str = "ken.publisher-domain-head/v1";

/// Domain separator for individual committed prior exposure record digests.
pub const EXPOSURE_RECORD_DOMAIN: &str = "ken.publisher-exposure/v1";

/// Errors produced when an overlap index, ledger partition, or history query is
/// structurally malformed (as opposed to runtime `Review` blocking outcomes).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HistoryError {
    /// Required identifier was empty, whitespace-only, or contained a NUL byte.
    #[error("invalid history identifier {field}: {detail}")]
    InvalidIdentifier {
        /// Name of the field that failed validation.
        field: &'static str,
        /// Reason validation failed.
        detail: String,
    },
    /// Overlap index generation was zero (must be `>= 1`).
    #[error("invalid overlap index generation: must be >= 1")]
    InvalidGeneration,
    /// Policy revision was zero (must be `>= 1`).
    #[error("invalid policy revision: must be >= 1")]
    InvalidPolicyRevision,
    /// Overlap index specification contained duplicate audience profiles.
    #[error("duplicate audience profile {audience_id:?} in overlap index")]
    DuplicateAudience {
        /// Duplicated canonical audience identifier.
        audience_id: String,
    },
    /// Ledger already contained a partition with the same domain identifier.
    #[error("duplicate ledger partition {domain_id:?}")]
    DuplicatePartition {
        /// Duplicated composition domain identifier.
        domain_id: String,
    },
    /// Ledger already contained an exposure with the same exposure identifier.
    #[error("duplicate exposure identifier {exposure_id:?} in ledger")]
    DuplicateExposure {
        /// Duplicated exposure identifier.
        exposure_id: String,
    },
    /// Appended exposure did not belong to the target partition or skipped sequence order.
    #[error(
        "invalid exposure append in domain {domain_id:?}: expected sequence {expected}, got {found}"
    )]
    InvalidExposureSequence {
        /// Partition domain identifier.
        domain_id: String,
        /// Next monotonic sequence expected by the partition.
        expected: u64,
        /// Sequence supplied on the exposure record.
        found: u64,
    },
    /// Appended exposure's `domain_id` disagreed with the owning partition.
    #[error("exposure domain {exposure_domain:?} does not match partition {partition_domain:?}")]
    ExposureDomainMismatch {
        /// Partition's domain identifier.
        partition_domain: String,
        /// Exposure's declared domain identifier.
        exposure_domain: String,
    },
    /// Canonical JCS commitment hashing failed.
    #[error("canonical history commitment failed: {0}")]
    Canon(#[from] CanonError),
}

/// Evidence governing whether an audience is safely separated from unrelated
/// audiences (`RFC 12` §5, `DC06`).
///
/// A policy namespace alone is never sufficient evidence of audience separation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SeparationEvidence {
    /// Independently attested audience boundary separating this audience from
    /// other [`Self::VerifiedDisjoint`] audiences unless connected by alias,
    /// collusion, forwarding, or shared non-public composition domain.
    VerifiedDisjoint {
        /// Identifier of the separation attestation.
        #[serde(rename = "attestationId", alias = "attestation_id")]
        attestation_id: String,
        /// Trusted authority that verified audience separation.
        #[serde(rename = "attestedBy", alias = "attested_by")]
        attested_by: String,
    },
    /// Separation was claimed solely by a distinct policy namespace; `RFC 12` §5
    /// explicitly rejects this as insufficient evidence and yields `Review`.
    PolicyNamespaceOnly {
        /// Policy namespace name that cannot establish audience separation.
        namespace: String,
    },
    /// Audience separation or membership is unresolved; yields `Review`.
    Ambiguous {
        /// Diagnostic detail explaining why separation is unresolved.
        detail: String,
    },
}

/// One audience profile in the trusted publisher [`OverlapIndex`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AudienceRecord {
    /// Canonical or active audience identifier.
    pub audience_id: String,
    /// Historical, renamed, or alternate aliases for this audience.
    pub aliases: BTreeSet<String>,
    /// Composition domains associated with this audience across policy revisions.
    pub composition_domains: BTreeSet<String>,
    /// Collusion or recipient-membership cohorts shared with overlapping audiences.
    pub collusion_groups: BTreeSet<String>,
    /// Policy namespaces associated with this audience (informational; never separates).
    pub policy_namespaces: BTreeSet<String>,
    /// Verification evidence for safe separation from unrelated audiences.
    pub separation: SeparationEvidence,
}

/// Explicit overlap or alias relationship between two audiences (`RFC 12` §5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverlapEdge {
    /// Two audience identifiers refer to the same audience (e.g. across a rename).
    /// Treated symmetrically so prior and renamed identities share full history.
    Alias {
        /// Prior or alternate audience identifier.
        from_audience: String,
        /// Renamed or canonical audience identifier.
        to_audience: String,
    },
    /// Symmetric overlap under the declared collusion or shared-recipient model.
    Collusion {
        /// First overlapping audience.
        audience_a: String,
        /// Second overlapping audience.
        audience_b: String,
        /// Collusion cohort or shared-membership basis.
        basis: String,
    },
    /// Directed forwarding within the threat model: releases sent to `from_audience`
    /// may be forwarded to `to_audience`, so `to_audience` observes `from_audience`.
    Forwarding {
        /// Audience that originally received the release.
        from_audience: String,
        /// Audience that may receive forwarded releases.
        to_audience: String,
    },
    /// Unresolved overlap between two audiences; yields `Review` whenever either
    /// endpoint lies in the query's resolved audience closure.
    Ambiguous {
        /// First audience in the unresolved pair.
        audience_a: String,
        /// Second audience in the unresolved pair.
        audience_b: String,
        /// Explanation of why overlap cannot be ruled out.
        detail: String,
    },
}

/// Unvalidated specification used to construct a versioned [`OverlapIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapIndexSpec {
    /// Monotonic index generation (`>= 1`), incremented on every update (`U05`, `U09`).
    pub generation: u64,
    /// Global public-disclosure composition domains applicable to every audience.
    pub public_domains: BTreeSet<String>,
    /// Audience profiles indexed by canonical audience identifier.
    pub audiences: Vec<AudienceRecord>,
    /// Explicit alias, collusion, forwarding, and ambiguous overlap edges.
    pub edges: Vec<OverlapEdge>,
}

/// Validated, versioned publisher overlap index with canonical SHA-256 identity (`U05`).
///
/// Permuting the order of `audiences` or `edges` in [`OverlapIndexSpec`] produces
/// the same canonical `index_digest` and identical overlap closures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapIndex {
    generation: u64,
    index_digest: String,
    public_domains: BTreeSet<String>,
    audiences: BTreeMap<String, AudienceRecord>,
    edges: BTreeSet<OverlapEdge>,
}

impl OverlapIndex {
    /// Validates `spec` and computes its canonical `ken.publisher-overlap-index/v1` digest.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] if `generation == 0`, any identifier is invalid, or
    /// duplicate canonical audience identifiers are present.
    pub fn from_spec(spec: OverlapIndexSpec) -> Result<Self, HistoryError> {
        if spec.generation == 0 {
            return Err(HistoryError::InvalidGeneration);
        }
        for domain in &spec.public_domains {
            validate_id("publicDomains[]", domain)?;
        }

        let mut audiences = BTreeMap::new();
        for rec in spec.audiences {
            validate_audience_record(&rec)?;
            if audiences.contains_key(&rec.audience_id) {
                return Err(HistoryError::DuplicateAudience {
                    audience_id: rec.audience_id,
                });
            }
            audiences.insert(rec.audience_id.clone(), rec);
        }

        let mut edges = BTreeSet::new();
        for edge in spec.edges {
            validate_overlap_edge(&edge)?;
            edges.insert(edge);
        }

        let index_digest = compute_overlap_index_digest(
            spec.generation,
            &spec.public_domains,
            &audiences,
            &edges,
        )?;
        Ok(Self {
            generation: spec.generation,
            index_digest,
            public_domains: spec.public_domains,
            audiences,
            edges,
        })
    }

    /// Monotonic generation number of this overlap index (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Canonical SHA-256 hex digest over the versioned overlap index.
    #[must_use]
    pub fn index_digest(&self) -> &str {
        &self.index_digest
    }

    /// Global public-disclosure composition domains applicable to every audience.
    #[must_use]
    pub const fn public_domains(&self) -> &BTreeSet<String> {
        &self.public_domains
    }

    /// Canonically ordered audience profiles keyed by canonical `audience_id`.
    #[must_use]
    pub const fn audiences(&self) -> &BTreeMap<String, AudienceRecord> {
        &self.audiences
    }

    /// Canonically ordered set of explicit overlap edges.
    #[must_use]
    pub const fn edges(&self) -> &BTreeSet<OverlapEdge> {
        &self.edges
    }

    /// Returns `true` if `identifier` is registered as a canonical audience, alias, or
    /// endpoint of an explicit overlap edge in this index.
    #[must_use]
    pub fn knows_identifier(&self, identifier: &str) -> bool {
        if self.audiences.contains_key(identifier) {
            return true;
        }
        if self
            .audiences
            .values()
            .any(|rec| rec.aliases.contains(identifier))
        {
            return true;
        }
        self.edges
            .iter()
            .any(|edge| edge_mentions(edge, identifier))
    }
}

/// Approval state for an external import (`RFC 12` §5, `U05`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExternalImportApproval {
    /// Explicitly approved by a trusted policy owner for inclusion in composition history.
    Approved {
        /// Approval identifier.
        approval_id: String,
        /// Approving authority identifier.
        approved_by: String,
    },
    /// Unapproved or pending verification; blocks affected releases with `Review`.
    Unverified {
        /// Diagnostic detail explaining why approval is incomplete.
        detail: String,
    },
}

/// Audience visibility scope of an imported external release.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum ExternalImportScope {
    /// Public external disclosure applicable to every audience.
    GlobalPublic,
    /// External disclosure applicable to the listed audiences and any overlapping audiences.
    Audiences {
        /// Target audiences that received or can observe the imported release.
        audiences: BTreeSet<String>,
    },
}

/// Category of a committed prior exposure (`RFC 12` §2, §5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExposureKind {
    /// Prior `PublicMaterial` release; applies to every audience.
    PublicDisclosure,
    /// Prior `FullDisclosure` release for its audience; modeled as known information.
    FullDisclosure,
    /// Prior `RestrictedAggregate` release with protected unit-membership witness.
    RestrictedAggregate {
        /// Identifier of the protected membership witness in restricted storage.
        membership_witness_id: String,
    },
    /// Imported release from another publisher (`RFC 12` §5).
    ExternalImport {
        /// Originating external publisher identifier.
        source_publisher: String,
        /// Approval state of this external import.
        approval: ExternalImportApproval,
        /// Audience visibility scope of the import.
        scope: ExternalImportScope,
    },
}

/// Availability of the protected audit/membership witness for a prior exposure (`RFC 12` §5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WitnessAvailability {
    /// Protected witness is intact with its canonical digest.
    Present {
        /// Canonical SHA-256 hex digest of the protected witness.
        witness_digest: String,
    },
    /// Exposure does not require a restricted membership witness.
    NotRequired,
    /// Protected witness was deleted or lost; blocks affected releases (`Review`).
    Missing {
        /// Explanation of the missing witness.
        detail: String,
    },
}

/// One committed prior exposure stored in a protected ledger partition (`RFC 12` §5, `U05`).
///
/// Deliberately omits `Serialize` so private exposure records stay inside the
/// trusted publisher boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorExposureRecord {
    /// Unique identifier of this committed exposure.
    pub exposure_id: String,
    /// Composition domain partition owning this exposure.
    pub domain_id: String,
    /// Strictly increasing 1-based sequence number within `domain_id`.
    pub sequence: u64,
    /// Identifier of the private `ken.release-decision/v1` record authorizing this exposure.
    pub decision_id: String,
    /// Audience to which the exposure was committed.
    pub audience_id: String,
    /// Policy identifier active when this exposure was committed.
    pub policy_id: String,
    /// Policy revision active when this exposure was committed (`>= 1`).
    pub policy_revision: u64,
    /// Release mode recorded for this exposure.
    pub mode: ReleaseMode,
    /// Category of prior exposure (public, full, restricted aggregate, or external import).
    pub kind: ExposureKind,
    /// Logical artifact or file name (informational; renaming never resets history).
    pub artifact_name: String,
    /// Canonical SHA-256 hex digest of the committed release bytes.
    pub byte_digest: String,
    /// Availability of protected membership/audit witness for this exposure.
    pub witness: WitnessAvailability,
    /// Optional `U02` linkage summary for direct bridging into [`super::DisclosureContext`].
    pub release_summary: Option<PriorReleaseSummary>,
}

impl PriorExposureRecord {
    /// Computes the canonical `ken.publisher-exposure/v1` digest of this exposure record.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] if any required field is malformed or canonicalization fails.
    pub fn canonical_digest(&self) -> Result<String, HistoryError> {
        validate_exposure_record(self)?;
        let value = json!({
            "exposureId": self.exposure_id,
            "domainId": self.domain_id,
            "sequence": self.sequence,
            "decisionId": self.decision_id,
            "audienceId": self.audience_id,
            "policyId": self.policy_id,
            "policyRevision": self.policy_revision,
            "mode": self.mode,
            "kind": self.kind,
            "artifactName": self.artifact_name,
            "byteDigest": self.byte_digest,
            "witness": self.witness,
        });
        Ok(domain_digest_hex(EXPOSURE_RECORD_DOMAIN, &value)?)
    }
}

/// Restore completeness state of one ledger partition (`RFC 12` §5, `DC06`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PartitionRestoreState {
    /// Partition is intact and completely restored.
    Complete,
    /// Restore stopped early or missed trailing exposure records (`Review`).
    IncompleteRestore {
        /// Expected head sequence from backup manifest or checkpoint.
        expected_sequence: u64,
        /// Highest sequence actually restored.
        restored_sequence: u64,
    },
    /// Partition storage is offline, missing, or unreadable (`Review`).
    Unavailable {
        /// Diagnostic reason the partition cannot be read.
        detail: String,
    },
}

/// High-water watermark for one composition domain used to catch unexplained history drops.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainWatermark {
    /// Composition domain identifier.
    pub domain_id: String,
    /// Minimum expected sequence number (any lower observed sequence triggers `Review`).
    pub min_expected_sequence: u64,
    /// Optional canonical head digest expected at `min_expected_sequence` to detect history forks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_head_digest: Option<String>,
}

/// Canonical head commitment of one composition domain partition (`RFC 12` §5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainHeadBinding {
    /// Composition domain identifier.
    pub domain_id: String,
    /// Highest committed sequence (`0` for an intact empty genesis partition).
    pub head_sequence: u64,
    /// Canonical chained SHA-256 hex digest over all exposures in this partition.
    pub head_digest: String,
    /// Count of committed exposure records in this partition.
    pub exposure_count: u64,
}

/// One composition-domain partition inside [`ProtectedHistoryLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerPartition {
    domain_id: String,
    exposures: Vec<PriorExposureRecord>,
    claimed_head_sequence: u64,
    claimed_head_digest: String,
    restore_state: PartitionRestoreState,
}

impl LedgerPartition {
    /// Creates a healthy empty genesis partition for `domain_id` (`head_sequence == 0`).
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] if `domain_id` is empty/invalid or canonical hashing fails.
    pub fn empty(domain_id: impl Into<String>) -> Result<Self, HistoryError> {
        let domain_id = domain_id.into();
        validate_id("domainId", &domain_id)?;
        let claimed_head_digest = genesis_domain_head_digest(&domain_id)?;
        Ok(Self {
            domain_id,
            exposures: Vec::new(),
            claimed_head_sequence: 0,
            claimed_head_digest,
            restore_state: PartitionRestoreState::Complete,
        })
    }

    /// Constructs a partition from restored storage state, preserving any incomplete
    /// restore marker, sequence gap, or head mismatch so [`resolve_history_snapshot`]
    /// can detect and block with `Review`.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] if `domain_id` or `claimed_head_digest` is empty/invalid.
    pub fn from_restored_state(
        domain_id: impl Into<String>,
        exposures: Vec<PriorExposureRecord>,
        claimed_head_sequence: u64,
        claimed_head_digest: impl Into<String>,
        restore_state: PartitionRestoreState,
    ) -> Result<Self, HistoryError> {
        let domain_id = domain_id.into();
        let claimed_head_digest = claimed_head_digest.into();
        validate_id("domainId", &domain_id)?;
        validate_id("claimedHeadDigest", &claimed_head_digest)?;
        Ok(Self {
            domain_id,
            exposures,
            claimed_head_sequence,
            claimed_head_digest,
            restore_state,
        })
    }

    /// Appends one committed exposure at `claimed_head_sequence + 1` and advances the
    /// chained domain head digest.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] if the exposure belongs to another domain, violates
    /// monotonic sequence order, duplicates an existing `exposure_id`, or has invalid fields.
    pub fn append(&mut self, exposure: PriorExposureRecord) -> Result<(), HistoryError> {
        if exposure.domain_id != self.domain_id {
            return Err(HistoryError::ExposureDomainMismatch {
                partition_domain: self.domain_id.clone(),
                exposure_domain: exposure.domain_id,
            });
        }
        let expected_seq = self.claimed_head_sequence.checked_add(1).ok_or(
            HistoryError::InvalidExposureSequence {
                domain_id: self.domain_id.clone(),
                expected: u64::MAX,
                found: exposure.sequence,
            },
        )?;
        if exposure.sequence != expected_seq {
            return Err(HistoryError::InvalidExposureSequence {
                domain_id: self.domain_id.clone(),
                expected: expected_seq,
                found: exposure.sequence,
            });
        }
        if self
            .exposures
            .iter()
            .any(|existing| existing.exposure_id == exposure.exposure_id)
        {
            return Err(HistoryError::DuplicateExposure {
                exposure_id: exposure.exposure_id,
            });
        }
        let exp_digest = exposure.canonical_digest()?;
        let next_head = chain_domain_head_digest(
            &self.domain_id,
            &self.claimed_head_digest,
            exposure.sequence,
            &exp_digest,
        )?;
        self.exposures.push(exposure);
        self.claimed_head_sequence = expected_seq;
        self.claimed_head_digest = next_head;
        Ok(())
    }

    /// Updates the restore completeness state of this partition.
    pub fn set_restore_state(&mut self, restore_state: PartitionRestoreState) {
        self.restore_state = restore_state;
    }

    /// Composition domain identifier owned by this partition.
    #[must_use]
    pub fn domain_id(&self) -> &str {
        &self.domain_id
    }

    /// Committed exposure records currently held in this partition.
    #[must_use]
    pub fn exposures(&self) -> &[PriorExposureRecord] {
        &self.exposures
    }

    /// Claimed head sequence of this partition.
    #[must_use]
    pub const fn claimed_head_sequence(&self) -> u64 {
        self.claimed_head_sequence
    }

    /// Claimed chained head digest of this partition.
    #[must_use]
    pub fn claimed_head_digest(&self) -> &str {
        &self.claimed_head_digest
    }

    /// Restore completeness state of this partition.
    #[must_use]
    pub const fn restore_state(&self) -> &PartitionRestoreState {
        &self.restore_state
    }
}

/// Protected in-memory view of ledger partitions and integrity watermarks (`U05`).
///
/// Durable multi-domain transaction persistence belongs to `U09` (`flyingrobots/ken#114`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedHistoryLedger {
    partitions: BTreeMap<String, LedgerPartition>,
    expected_domains: BTreeSet<String>,
    watermarks: BTreeMap<String, DomainWatermark>,
    min_expected_overlap_generation: Option<u64>,
}

impl ProtectedHistoryLedger {
    /// Creates an empty protected history ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a new [`LedgerPartition`] and records its domain in the expected-domain manifest.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError::DuplicatePartition`] if a partition for `domain_id` already exists,
    /// or [`HistoryError::DuplicateExposure`] if any exposure ID collides across partitions.
    pub fn insert_partition(&mut self, partition: LedgerPartition) -> Result<(), HistoryError> {
        if self.partitions.contains_key(&partition.domain_id) {
            return Err(HistoryError::DuplicatePartition {
                domain_id: partition.domain_id,
            });
        }
        let existing_ids: BTreeSet<&str> = self
            .partitions
            .values()
            .flat_map(|p| p.exposures.iter().map(|e| e.exposure_id.as_str()))
            .collect();
        for exp in &partition.exposures {
            if existing_ids.contains(exp.exposure_id.as_str()) {
                return Err(HistoryError::DuplicateExposure {
                    exposure_id: exp.exposure_id.clone(),
                });
            }
        }
        self.expected_domains.insert(partition.domain_id.clone());
        self.partitions
            .insert(partition.domain_id.clone(), partition);
        Ok(())
    }

    /// Removes a partition from the live partition map while retaining its entry in
    /// `expected_domains`, simulating a lost or unmounted ledger shard.
    pub fn remove_partition(&mut self, domain_id: &str) -> Option<LedgerPartition> {
        self.partitions.remove(domain_id)
    }

    /// Registers a domain that must exist in the ledger manifest even if currently absent.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError::InvalidIdentifier`] if `domain_id` is invalid.
    pub fn register_expected_domain(
        &mut self,
        domain_id: impl Into<String>,
    ) -> Result<(), HistoryError> {
        let domain_id = domain_id.into();
        validate_id("expectedDomain", &domain_id)?;
        self.expected_domains.insert(domain_id);
        Ok(())
    }

    /// Records a monotonic high-water [`DomainWatermark`] for unexplained-drop detection.
    ///
    /// Updates with a lower `min_expected_sequence` than an existing checkpoint are ignored so
    /// the stronger high-water sequence is preserved. Equal-sequence updates retain any already
    /// pinned `expected_head_digest` and only populate it when previously unset.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError::InvalidIdentifier`] if `watermark.domain_id` or its digest is invalid.
    pub fn set_watermark(&mut self, watermark: DomainWatermark) -> Result<(), HistoryError> {
        validate_watermark(&watermark)?;
        self.expected_domains.insert(watermark.domain_id.clone());
        match self.watermarks.entry(watermark.domain_id.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(watermark);
            }
            Entry::Occupied(mut slot) => {
                let existing = slot.get_mut();
                match watermark
                    .min_expected_sequence
                    .cmp(&existing.min_expected_sequence)
                {
                    Ordering::Greater => {
                        *existing = watermark;
                    }
                    Ordering::Equal => {
                        if existing.expected_head_digest.is_none()
                            && watermark.expected_head_digest.is_some()
                        {
                            existing.expected_head_digest = watermark.expected_head_digest;
                        }
                    }
                    Ordering::Less => {}
                }
            }
        }
        Ok(())
    }

    /// Sets the minimum expected overlap-index generation observed by prior checkpoints.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError::InvalidGeneration`] if `generation == 0`.
    pub fn set_min_expected_overlap_generation(
        &mut self,
        generation: u64,
    ) -> Result<(), HistoryError> {
        if generation == 0 {
            return Err(HistoryError::InvalidGeneration);
        }
        self.min_expected_overlap_generation = Some(
            self.min_expected_overlap_generation
                .map_or(generation, |prev| prev.max(generation)),
        );
        Ok(())
    }

    /// Looks up a partition by `domain_id`.
    #[must_use]
    pub fn partition(&self, domain_id: &str) -> Option<&LedgerPartition> {
        self.partitions.get(domain_id)
    }

    /// Looks up a mutable partition by `domain_id`.
    pub fn partition_mut(&mut self, domain_id: &str) -> Option<&mut LedgerPartition> {
        self.partitions.get_mut(domain_id)
    }

    /// Returns all currently mounted partitions in canonical `domain_id` order.
    #[must_use]
    pub const fn partitions(&self) -> &BTreeMap<String, LedgerPartition> {
        &self.partitions
    }

    /// Returns all domains expected by the ledger manifest.
    #[must_use]
    pub const fn expected_domains(&self) -> &BTreeSet<String> {
        &self.expected_domains
    }

    /// Returns all registered high-water domain watermarks.
    #[must_use]
    pub const fn watermarks(&self) -> &BTreeMap<String, DomainWatermark> {
        &self.watermarks
    }

    /// Returns the minimum expected overlap-index generation recorded on this ledger, if any.
    #[must_use]
    pub const fn min_expected_overlap_generation(&self) -> Option<u64> {
        self.min_expected_overlap_generation
    }
}

/// Optional prior watermark expectation checked during history resolution to detect
/// unexplained drops in exposure history (`RFC 12` §5, `U05`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum HistoryWatermarkCheck {
    /// Enforce only the watermarks and expected-domain manifest stored on the ledger.
    #[default]
    LedgerOnly,
    /// Require the overlap index and every domain head to be at least as recent as
    /// a previously captured [`ProtectedSnapshotDescriptor`].
    AtLeastSnapshot(Box<ProtectedSnapshotDescriptor>),
    /// Enforce additional explicit domain watermarks alongside ledger watermarks.
    RequireWatermarks(Vec<DomainWatermark>),
}

/// Candidate coordinates submitted to [`resolve_history_snapshot`] (`U05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryQueryRequest {
    /// Target audience receiving the candidate release (canonical ID or alias).
    pub target_audience: String,
    /// Policy identifier governing the candidate release.
    pub policy_id: String,
    /// Policy revision governing the candidate release (`>= 1`).
    pub policy_revision: u64,
    /// Composition domain named by the candidate policy.
    pub candidate_composition_domain: String,
    /// Candidate logical artifact or file name (renaming never resets history).
    pub candidate_artifact_name: String,
    /// Bounded analysis limits enforced without truncating history.
    pub limits: AnalysisLimits,
    /// Optional watermark check against a prior snapshot or domain watermarks.
    pub watermark_check: HistoryWatermarkCheck,
}

impl HistoryQueryRequest {
    /// Builds a [`HistoryQueryRequest`] directly from a validated `U01` [`ReleasePolicy`].
    #[must_use]
    pub fn from_policy(
        policy: &ReleasePolicy,
        target_audience: impl Into<String>,
        candidate_artifact_name: impl Into<String>,
        watermark_check: HistoryWatermarkCheck,
    ) -> Self {
        Self {
            target_audience: target_audience.into(),
            policy_id: policy.policy_id().to_owned(),
            policy_revision: policy.revision(),
            candidate_composition_domain: policy.composition_domain().to_owned(),
            candidate_artifact_name: candidate_artifact_name.into(),
            limits: policy.analysis_limits(),
            watermark_check,
        }
    }
}

/// Internal trusted-publisher audit reason explaining why history resolution yielded `Review`.
///
/// Detailed reasons belong exclusively to privileged publisher audit records (`RFC 12` §6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HistoryResolutionReason {
    /// Target audience was not registered in the overlap index (`Review`).
    UnknownAudience {
        /// Unregistered target audience identifier.
        audience_id: String,
    },
    /// Audience claimed separation solely via policy namespace (`RFC 12` §5, `Review`).
    InsufficientSeparationEvidence {
        /// Audience lacking verified separation evidence.
        audience_id: String,
        /// Policy namespace that cannot establish audience separation.
        namespace: String,
    },
    /// Audience separation or membership was explicitly marked ambiguous (`Review`).
    AmbiguousAudienceOverlap {
        /// Audience with ambiguous separation status.
        audience_id: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Explicit ambiguous overlap edge touched the resolved audience closure (`Review`).
    AmbiguousOverlapEdge {
        /// First audience in the unresolved pair.
        audience_a: String,
        /// Second audience in the unresolved pair.
        audience_b: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Ledger contained a non-public exposure for an audience missing from the overlap index (`Review`).
    UnindexedExposureAudience {
        /// Ledger partition containing the unindexed exposure.
        domain_id: String,
        /// Audience identifier absent from the overlap index.
        audience_id: String,
    },
    /// Required composition domain partition was absent from the ledger (`Review`).
    MissingLedgerPartition {
        /// Missing composition domain identifier.
        domain_id: String,
    },
    /// Applicable ledger partition was only partially restored (`Review`).
    IncompleteRestore {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Sequence expected by the restore manifest.
        expected_sequence: u64,
        /// Highest sequence actually restored.
        restored_sequence: u64,
    },
    /// Applicable ledger partition was offline or unreadable (`Review`).
    HistoryUnavailable {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Diagnostic reason.
        detail: String,
    },
    /// Observed domain sequence dropped below a known high-water watermark (`Review`).
    UnexplainedHistoryDrop {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Minimum expected sequence from checkpoint or prior snapshot.
        expected_min_sequence: u64,
        /// Lower sequence currently observed in the ledger.
        observed_sequence: u64,
    },
    /// Domain history at a watermark sequence diverged from its recorded head digest (`Review`).
    WatermarkHistoryDivergence {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Sequence at which the chained head digest diverged.
        watermark_sequence: u64,
    },
    /// Partition exposures skipped or repeated a sequence number (`Review`).
    ExposureSequenceGap {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Expected contiguous sequence number.
        expected_sequence: u64,
        /// Observed non-contiguous sequence number.
        observed_sequence: u64,
    },
    /// Partition's claimed head sequence or head digest disagreed with recomputed hash chain (`Review`).
    CorruptedDomainHead {
        /// Affected composition domain identifier.
        domain_id: String,
    },
    /// Relevant prior exposure was missing its protected membership/audit witness (`Review`).
    MissingExposureWitness {
        /// Owning composition domain identifier.
        domain_id: String,
        /// Exposure identifier whose witness is missing.
        exposure_id: String,
    },
    /// Applicable external import lacked trusted policy-owner approval (`Review`).
    UnverifiedExternalImport {
        /// Owning composition domain identifier.
        domain_id: String,
        /// Exposure identifier of the unverified external import.
        exposure_id: String,
    },
    /// Overlap index generation dropped below a previously observed generation (`Review`).
    OverlapGenerationRegression {
        /// Minimum expected overlap index generation.
        expected_min_generation: u64,
        /// Lower overlap index generation observed.
        observed_generation: u64,
    },
    /// Resolution exceeded configured [`AnalysisLimits`] without truncating history (`Review`).
    AnalysisBudgetExhausted {
        /// Limit name (`"maxWorkSteps"`, `"maxCells"`, or `"maxBytes"`).
        limit: &'static str,
        /// Observed amount when the limit was exceeded.
        observed: u64,
        /// Configured limit.
        max: u64,
    },
}

impl HistoryResolutionReason {
    /// Returns `true` if this reason indicates unresolved audience overlap.
    #[must_use]
    pub const fn is_overlap_issue(&self) -> bool {
        matches!(
            self,
            Self::UnknownAudience { .. }
                | Self::InsufficientSeparationEvidence { .. }
                | Self::AmbiguousAudienceOverlap { .. }
                | Self::AmbiguousOverlapEdge { .. }
                | Self::UnindexedExposureAudience { .. }
                | Self::OverlapGenerationRegression { .. }
        )
    }

    /// Returns `true` if this reason indicates missing, unhealthy, or incomplete history.
    #[must_use]
    pub const fn is_history_issue(&self) -> bool {
        !self.is_overlap_issue()
    }
}

/// Reason a previously resolved [`ProtectedHistorySnapshot`] is no longer fresh
/// against the current [`OverlapIndex`] and [`ProtectedHistoryLedger`] (`U05`, `U09`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StalenessReason {
    /// Overlap index generation changed since the snapshot was taken.
    OverlapIndexGenerationChanged {
        /// Generation bound in the snapshot.
        snapshot_generation: u64,
        /// Current overlap index generation.
        current_generation: u64,
    },
    /// Overlap index canonical digest changed since the snapshot was taken.
    OverlapIndexDigestChanged {
        /// Digest bound in the snapshot.
        snapshot_digest: String,
        /// Current overlap index digest.
        current_digest: String,
    },
    /// A bound composition domain head advanced, regressed, or changed digest.
    DomainHeadChanged {
        /// Affected composition domain identifier.
        domain_id: String,
        /// Sequence bound in the snapshot.
        snapshot_sequence: u64,
        /// Sequence currently observed.
        current_sequence: u64,
    },
    /// A bound composition domain partition is no longer present in the ledger.
    DomainPartitionMissing {
        /// Missing domain identifier.
        domain_id: String,
    },
    /// A bound composition domain partition is no longer in [`PartitionRestoreState::Complete`].
    DomainPartitionUnhealthy {
        /// Unhealthy domain identifier.
        domain_id: String,
    },
    /// The set of applicable public domains changed since the snapshot was taken.
    ApplicableDomainSetChanged {
        /// Newly added public domain not bound in the snapshot.
        added_domain_id: String,
    },
}

/// Freshness status of a [`ProtectedHistorySnapshot`] against current index and ledger state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum SnapshotFreshness {
    /// Overlap index generation, digest, and every bound domain head match exactly.
    Fresh,
    /// One or more index or domain bindings changed; evaluation must re-read and re-evaluate.
    Stale {
        /// Canonically ordered staleness reasons.
        reasons: BTreeSet<StalenessReason>,
    },
}

/// Redacted per-domain summary row for audit reporting (contains zero protected unit payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedDomainRow {
    /// Composition domain identifier.
    pub domain_id: String,
    /// Committed head sequence bound in the snapshot.
    pub head_sequence: u64,
    /// Canonical chained head digest bound in the snapshot.
    pub head_digest: String,
    /// Total included prior exposures from this domain.
    pub included_exposure_count: usize,
    /// Included `PublicDisclosure` count from this domain.
    pub public_exposure_count: usize,
    /// Included `RestrictedAggregate` count from this domain.
    pub restricted_exposure_count: usize,
    /// Included `FullDisclosure` count from this domain.
    pub full_disclosure_count: usize,
    /// Included approved `ExternalImport` count from this domain.
    pub external_import_count: usize,
}

/// Redacted domain-membership matrix summarizing a resolved history snapshot (`U05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactedDomainMatrix {
    /// Canonical snapshot descriptor digest.
    pub snapshot_digest: String,
    /// Overlap index generation bound by this snapshot.
    pub overlap_index_generation: u64,
    /// Canonical overlap index digest bound by this snapshot.
    pub overlap_index_digest: String,
    /// Number of audiences in the resolved overlap closure.
    pub resolved_audience_count: usize,
    /// Number of verified-disjoint audiences excluded from private history.
    pub excluded_disjoint_audience_count: usize,
    /// Ordered per-domain summary rows.
    pub domain_rows: Vec<RedactedDomainRow>,
}

/// Scoped, versioned snapshot identity binding the overlap index generation and every
/// applicable domain head (`RFC 12` §5, `U05`, `U08`, `U09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectedSnapshotDescriptor {
    snapshot_digest: String,
    target_audience: String,
    policy_id: String,
    policy_revision: u64,
    overlap_index_generation: u64,
    overlap_index_digest: String,
    resolved_audiences: BTreeSet<String>,
    excluded_disjoint_audiences: BTreeSet<String>,
    applicable_domain_heads: BTreeMap<String, DomainHeadBinding>,
    included_exposure_ids: BTreeSet<String>,
}

impl ProtectedSnapshotDescriptor {
    /// Canonical `ken.publisher-history-snapshot/v1` SHA-256 hex digest.
    #[must_use]
    pub fn snapshot_digest(&self) -> &str {
        &self.snapshot_digest
    }

    /// Target audience that initiated this history query.
    #[must_use]
    pub fn target_audience(&self) -> &str {
        &self.target_audience
    }

    /// Policy identifier bound to this snapshot.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Policy revision bound to this snapshot.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Overlap index generation bound to this snapshot.
    #[must_use]
    pub const fn overlap_index_generation(&self) -> u64 {
        self.overlap_index_generation
    }

    /// Canonical overlap index digest bound to this snapshot.
    #[must_use]
    pub fn overlap_index_digest(&self) -> &str {
        &self.overlap_index_digest
    }

    /// Transitive audience closure (aliases, collusion, shared domains, forwarding).
    #[must_use]
    pub const fn resolved_audiences(&self) -> &BTreeSet<String> {
        &self.resolved_audiences
    }

    /// Verified-disjoint audiences whose private exposures were excluded.
    #[must_use]
    pub const fn excluded_disjoint_audiences(&self) -> &BTreeSet<String> {
        &self.excluded_disjoint_audiences
    }

    /// Strictly ordered map of every applicable composition domain and its bound head.
    #[must_use]
    pub const fn applicable_domain_heads(&self) -> &BTreeMap<String, DomainHeadBinding> {
        &self.applicable_domain_heads
    }

    /// Ordered canonical set of all prior exposure IDs included in this snapshot.
    #[must_use]
    pub const fn included_exposure_ids(&self) -> &BTreeSet<String> {
        &self.included_exposure_ids
    }
}

/// Private trusted-publisher history snapshot covering all relevant prior exposures (`U05`).
///
/// Deliberately omits `Serialize` so private exposure records cannot cross an
/// unprivileged boundary. Resolving a snapshot never authorizes publication alone;
/// it supplies prior exposures to `U02`/`U04`/`U08` and version bindings to `U09`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedHistorySnapshot {
    descriptor: ProtectedSnapshotDescriptor,
    exposures: Vec<PriorExposureRecord>,
}

impl ProtectedHistorySnapshot {
    /// Scoped, versioned snapshot descriptor binding overlap generation and domain heads.
    #[must_use]
    pub const fn descriptor(&self) -> &ProtectedSnapshotDescriptor {
        &self.descriptor
    }

    /// All relevant prior exposures in canonical `(domain_id, sequence, exposure_id)` order.
    #[must_use]
    pub fn exposures(&self) -> &[PriorExposureRecord] {
        &self.exposures
    }

    /// Prior `PublicDisclosure` exposures included in this snapshot.
    #[must_use]
    pub fn public_exposures(&self) -> Vec<&PriorExposureRecord> {
        self.exposures
            .iter()
            .filter(|e| matches!(e.kind, ExposureKind::PublicDisclosure))
            .collect()
    }

    /// Prior `RestrictedAggregate` exposures included in this snapshot.
    #[must_use]
    pub fn restricted_exposures(&self) -> Vec<&PriorExposureRecord> {
        self.exposures
            .iter()
            .filter(|e| matches!(e.kind, ExposureKind::RestrictedAggregate { .. }))
            .collect()
    }

    /// Prior `FullDisclosure` exposures included in this snapshot.
    #[must_use]
    pub fn full_disclosure_exposures(&self) -> Vec<&PriorExposureRecord> {
        self.exposures
            .iter()
            .filter(|e| matches!(e.kind, ExposureKind::FullDisclosure))
            .collect()
    }

    /// Prior approved `ExternalImport` exposures included in this snapshot.
    #[must_use]
    pub fn external_import_exposures(&self) -> Vec<&PriorExposureRecord> {
        self.exposures
            .iter()
            .filter(|e| matches!(e.kind, ExposureKind::ExternalImport { .. }))
            .collect()
    }

    /// Extracts all attached `U02` [`PriorReleaseSummary`] records for direct feeding
    /// into [`super::DisclosureContext::prior_releases`].
    #[must_use]
    pub fn prior_release_summaries(&self) -> Vec<PriorReleaseSummary> {
        self.exposures
            .iter()
            .filter_map(|e| e.release_summary.clone())
            .collect()
    }

    /// Produces a redacted domain-membership summary matrix containing zero private unit payloads.
    #[must_use]
    pub fn redacted_domain_matrix(&self) -> RedactedDomainMatrix {
        let mut domain_rows = Vec::with_capacity(self.descriptor.applicable_domain_heads.len());
        for head in self.descriptor.applicable_domain_heads.values() {
            let mut included = 0usize;
            let mut public_count = 0usize;
            let mut restricted_count = 0usize;
            let mut full_count = 0usize;
            let mut import_count = 0usize;
            for exp in self
                .exposures
                .iter()
                .filter(|e| e.domain_id == head.domain_id)
            {
                included = included.saturating_add(1);
                match exp.kind {
                    ExposureKind::PublicDisclosure => public_count = public_count.saturating_add(1),
                    ExposureKind::RestrictedAggregate { .. } => {
                        restricted_count = restricted_count.saturating_add(1);
                    }
                    ExposureKind::FullDisclosure => full_count = full_count.saturating_add(1),
                    ExposureKind::ExternalImport { .. } => {
                        import_count = import_count.saturating_add(1);
                    }
                }
            }
            domain_rows.push(RedactedDomainRow {
                domain_id: head.domain_id.clone(),
                head_sequence: head.head_sequence,
                head_digest: head.head_digest.clone(),
                included_exposure_count: included,
                public_exposure_count: public_count,
                restricted_exposure_count: restricted_count,
                full_disclosure_count: full_count,
                external_import_count: import_count,
            });
        }
        RedactedDomainMatrix {
            snapshot_digest: self.descriptor.snapshot_digest.clone(),
            overlap_index_generation: self.descriptor.overlap_index_generation,
            overlap_index_digest: self.descriptor.overlap_index_digest.clone(),
            resolved_audience_count: self.descriptor.resolved_audiences.len(),
            excluded_disjoint_audience_count: self.descriptor.excluded_disjoint_audiences.len(),
            domain_rows,
        }
    }

    /// Verifies whether this snapshot is still fresh against `current_index` and
    /// `current_ledger` (`U05`, `U09`).
    ///
    /// Any change to the overlap index generation or digest invalidates the snapshot
    /// even if all previously bound domain heads still match.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] only if canonical hashing fails while recomputing a head.
    pub fn check_freshness(
        &self,
        current_index: &OverlapIndex,
        current_ledger: &ProtectedHistoryLedger,
    ) -> Result<SnapshotFreshness, HistoryError> {
        let mut reasons = BTreeSet::new();
        check_index_and_domain_set_freshness(
            &self.descriptor,
            current_index,
            current_ledger,
            &mut reasons,
        )?;
        check_bound_domain_heads_freshness(&self.descriptor, current_ledger, &mut reasons)?;
        if reasons.is_empty() {
            Ok(SnapshotFreshness::Fresh)
        } else {
            Ok(SnapshotFreshness::Stale { reasons })
        }
    }
}

/// Outcome of `U05` overlapping-audience and prior-release-history resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum HistoryResolutionOutcome {
    /// Overlap closure and history integrity succeeded; returns private snapshot.
    Resolved(Box<ProtectedHistorySnapshot>),
    /// Missing history, ambiguous overlap, corruption, or budget overrun blocked with `Review`.
    Blocked {
        /// Trusted publisher verdict (always [`ReleaseVerdict::Review`] for uncertainty/missing history).
        verdict: ReleaseVerdict,
        /// Ordered, deduplicated internal audit reasons (never exposed to unprivileged callers).
        reasons: Vec<HistoryResolutionReason>,
        /// Uniform unprivileged refusal status (`RELEASE_BLOCKED`).
        public_status: PublicReleaseStatus,
    },
}

impl HistoryResolutionOutcome {
    /// Translates this outcome into a `U01` [`OverlapResolution`] flag.
    #[must_use]
    pub fn overlap_resolution(&self) -> OverlapResolution {
        match self {
            Self::Resolved(_) => OverlapResolution::Resolved,
            Self::Blocked { reasons, .. } => {
                if reasons
                    .iter()
                    .any(HistoryResolutionReason::is_overlap_issue)
                {
                    OverlapResolution::Unresolved
                } else {
                    OverlapResolution::Resolved
                }
            }
        }
    }

    /// Translates this outcome into a `U01` [`HistoryAvailability`] flag.
    #[must_use]
    pub fn history_availability(&self) -> HistoryAvailability {
        match self {
            Self::Resolved(_) => HistoryAvailability::Available,
            Self::Blocked { reasons, .. } => {
                if reasons
                    .iter()
                    .any(HistoryResolutionReason::is_history_issue)
                {
                    HistoryAvailability::Missing
                } else {
                    HistoryAvailability::Available
                }
            }
        }
    }
}

/// Resolves all overlapping audiences (aliases, collusion, shared composition domains,
/// and directed forwarding) and constructs a versioned [`ProtectedHistorySnapshot`]
/// covering all relevant prior public, full, restricted, and approved external-import
/// releases (`RFC 12` §5, `DC06`, `U05`).
///
/// Missing history, incomplete restores, unexplained history drops, missing witnesses,
/// unverified external imports, ambiguous overlap, policy-namespace-only separation,
/// and exhausted analysis budgets block release with [`ReleaseVerdict::Review`] and
/// uniform [`RELEASE_BLOCKED_CODE`] without truncating history.
///
/// # Errors
///
/// Returns [`HistoryError`] only when the query request itself is structurally malformed
/// or canonical commitment hashing fails.
pub fn resolve_history_snapshot(
    index: &OverlapIndex,
    ledger: &ProtectedHistoryLedger,
    request: &HistoryQueryRequest,
) -> Result<HistoryResolutionOutcome, HistoryError> {
    validate_query_request(request)?;

    let mut ctx = ResolutionContext::new(request.limits);
    ctx.check_overlap_generation(index, ledger, request);
    let resolved_audiences = ctx.resolve_audience_closure(
        index,
        &request.target_audience,
        &request.candidate_composition_domain,
    );
    let excluded_disjoint =
        ctx.check_separation_and_ambiguity(index, &request.target_audience, &resolved_audiences);
    let watermarks = collect_watermarks(ledger, &request.watermark_check);
    let domain_plan = ctx.collect_applicable_domains(
        index,
        ledger,
        request,
        &resolved_audiences,
        &excluded_disjoint,
        &watermarks,
    );

    let (domain_heads, mut included_exposures) =
        ctx.verify_and_collect_exposures(ledger, &domain_plan, &resolved_audiences, &watermarks)?;

    if !ctx.reasons.is_empty() {
        return Ok(HistoryResolutionOutcome::Blocked {
            verdict: ReleaseVerdict::Review,
            reasons: ctx.reasons.into_iter().collect(),
            public_status: PublicReleaseStatus::Blocked {
                code: RELEASE_BLOCKED_CODE,
            },
        });
    }

    included_exposures.sort_by(|a, b| {
        a.domain_id
            .cmp(&b.domain_id)
            .then_with(|| a.sequence.cmp(&b.sequence))
            .then_with(|| a.exposure_id.cmp(&b.exposure_id))
    });
    let included_exposure_ids: BTreeSet<String> = included_exposures
        .iter()
        .map(|e| e.exposure_id.clone())
        .collect();
    let snapshot_digest = compute_snapshot_digest(
        request,
        index,
        &resolved_audiences,
        &excluded_disjoint,
        &domain_heads,
        &included_exposure_ids,
    )?;

    let descriptor = ProtectedSnapshotDescriptor {
        snapshot_digest,
        target_audience: request.target_audience.clone(),
        policy_id: request.policy_id.clone(),
        policy_revision: request.policy_revision,
        overlap_index_generation: index.generation(),
        overlap_index_digest: index.index_digest().to_owned(),
        resolved_audiences,
        excluded_disjoint_audiences: excluded_disjoint,
        applicable_domain_heads: domain_heads,
        included_exposure_ids,
    };
    Ok(HistoryResolutionOutcome::Resolved(Box::new(
        ProtectedHistorySnapshot {
            descriptor,
            exposures: included_exposures,
        },
    )))
}

struct ResolutionContext {
    limits: AnalysisLimits,
    work_steps: u64,
    estimated_bytes: usize,
    reasons: BTreeSet<HistoryResolutionReason>,
}

impl ResolutionContext {
    fn new(limits: AnalysisLimits) -> Self {
        Self {
            limits,
            work_steps: 0,
            estimated_bytes: 0,
            reasons: BTreeSet::new(),
        }
    }

    fn charge_work(&mut self, steps: u64) -> bool {
        self.work_steps = self.work_steps.saturating_add(steps);
        if self.work_steps > self.limits.max_work_steps {
            self.reasons
                .insert(HistoryResolutionReason::AnalysisBudgetExhausted {
                    limit: "maxWorkSteps",
                    observed: self.work_steps,
                    max: self.limits.max_work_steps,
                });
            return false;
        }
        true
    }

    fn charge_bytes(&mut self, bytes: usize) -> bool {
        self.estimated_bytes = self.estimated_bytes.saturating_add(bytes);
        if self.estimated_bytes > self.limits.max_bytes {
            self.reasons
                .insert(HistoryResolutionReason::AnalysisBudgetExhausted {
                    limit: "maxBytes",
                    observed: u64::try_from(self.estimated_bytes).unwrap_or(u64::MAX),
                    max: u64::try_from(self.limits.max_bytes).unwrap_or(u64::MAX),
                });
            return false;
        }
        true
    }

    fn check_overlap_generation(
        &mut self,
        index: &OverlapIndex,
        ledger: &ProtectedHistoryLedger,
        request: &HistoryQueryRequest,
    ) {
        if let Some(min_gen) = ledger.min_expected_overlap_generation
            && index.generation() < min_gen
        {
            self.reasons
                .insert(HistoryResolutionReason::OverlapGenerationRegression {
                    expected_min_generation: min_gen,
                    observed_generation: index.generation(),
                });
        }
        if let HistoryWatermarkCheck::AtLeastSnapshot(prev) = &request.watermark_check
            && index.generation() < prev.overlap_index_generation()
        {
            self.reasons
                .insert(HistoryResolutionReason::OverlapGenerationRegression {
                    expected_min_generation: prev.overlap_index_generation(),
                    observed_generation: index.generation(),
                });
        }
    }

    fn bfs_closure(
        &mut self,
        adj: &BTreeMap<String, BTreeSet<String>>,
        seeds: impl IntoIterator<Item = String>,
    ) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for seed in seeds {
            if visited.insert(seed.clone()) {
                queue.push_back(seed);
            }
        }
        while let Some(curr) = queue.pop_front() {
            if !self.charge_work(1) {
                break;
            }
            if let Some(neighbors) = adj.get(&curr) {
                for next in neighbors {
                    if !self.charge_work(1) {
                        return visited;
                    }
                    if visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        visited
    }

    fn resolve_audience_closure(
        &mut self,
        index: &OverlapIndex,
        target_audience: &str,
        candidate_composition_domain: &str,
    ) -> BTreeSet<String> {
        if !index.knows_identifier(target_audience) {
            self.reasons
                .insert(HistoryResolutionReason::UnknownAudience {
                    audience_id: target_audience.to_owned(),
                });
            return BTreeSet::from([target_audience.to_owned()]);
        }

        let graphs = build_overlap_graphs(index, target_audience, candidate_composition_domain);
        // Phase 1: find every audience that can receive the candidate release by
        // traversing symmetric edges and directed forwarding forward (`from -> to`).
        let candidate_recipients =
            self.bfs_closure(&graphs.forward_adj, [target_audience.to_owned()]);
        // Phase 2: collect every audience whose prior releases any recipient of the
        // candidate can observe via symmetric edges and backward forwarding (`to -> from`).
        self.bfs_closure(&graphs.backward_adj, candidate_recipients)
    }

    fn check_separation_and_ambiguity(
        &mut self,
        index: &OverlapIndex,
        target_audience: &str,
        resolved_audiences: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut excluded_disjoint = BTreeSet::new();
        for rec in index.audiences().values() {
            if !self.charge_work(1) {
                break;
            }
            match &rec.separation {
                SeparationEvidence::VerifiedDisjoint { .. } => {
                    let overlaps = resolved_audiences.contains(&rec.audience_id)
                        || !rec.aliases.is_disjoint(resolved_audiences);
                    if !overlaps {
                        excluded_disjoint.insert(rec.audience_id.clone());
                    }
                }
                SeparationEvidence::PolicyNamespaceOnly { namespace } => {
                    self.reasons
                        .insert(HistoryResolutionReason::InsufficientSeparationEvidence {
                            audience_id: rec.audience_id.clone(),
                            namespace: namespace.clone(),
                        });
                }
                SeparationEvidence::Ambiguous { detail } => {
                    self.reasons
                        .insert(HistoryResolutionReason::AmbiguousAudienceOverlap {
                            audience_id: rec.audience_id.clone(),
                            detail: detail.clone(),
                        });
                }
            }
        }

        // Every edge endpoint (and any known target audience) must be backed via alias
        // closure by an AudienceRecord whose SeparationEvidence was verified above.
        let alias_backed = self.collect_alias_backed_audiences(index);
        if index.knows_identifier(target_audience) && !alias_backed.contains(target_audience) {
            self.reasons
                .insert(HistoryResolutionReason::AmbiguousAudienceOverlap {
                    audience_id: target_audience.to_owned(),
                    detail:
                        "target audience lacks an alias-backed profile with verified separation"
                            .to_owned(),
                });
        }
        for edge in index.edges() {
            if !self.charge_work(1) {
                break;
            }
            let (ep_a, ep_b) = edge_endpoints(edge);
            for ep in [ep_a, ep_b] {
                if !alias_backed.contains(ep) {
                    self.reasons
                        .insert(HistoryResolutionReason::AmbiguousAudienceOverlap {
                        audience_id: ep.to_owned(),
                        detail:
                            "edge endpoint lacks an alias-backed profile with verified separation"
                                .to_owned(),
                    });
                }
            }
            if let OverlapEdge::Ambiguous {
                audience_a,
                audience_b,
                detail,
            } = edge
                && (resolved_audiences.contains(audience_a)
                    || resolved_audiences.contains(audience_b))
            {
                self.reasons
                    .insert(HistoryResolutionReason::AmbiguousOverlapEdge {
                        audience_a: audience_a.clone(),
                        audience_b: audience_b.clone(),
                        detail: detail.clone(),
                    });
            }
        }

        excluded_disjoint
    }

    fn collect_alias_backed_audiences(&mut self, index: &OverlapIndex) -> BTreeSet<String> {
        let mut alias_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut seeds = Vec::with_capacity(index.audiences().len());
        for rec in index.audiences().values() {
            seeds.push(rec.audience_id.clone());
            for alias in &rec.aliases {
                add_bidirectional(&mut alias_adj, &rec.audience_id, alias);
            }
        }
        for edge in index.edges() {
            if let OverlapEdge::Alias {
                from_audience,
                to_audience,
            } = edge
            {
                add_bidirectional(&mut alias_adj, from_audience, to_audience);
            }
        }
        self.bfs_closure(&alias_adj, seeds)
    }

    fn collect_applicable_domains(
        &mut self,
        index: &OverlapIndex,
        ledger: &ProtectedHistoryLedger,
        request: &HistoryQueryRequest,
        resolved_audiences: &BTreeSet<String>,
        excluded_disjoint: &BTreeSet<String>,
        watermarks: &BTreeMap<String, Vec<DomainWatermark>>,
    ) -> ApplicableDomainPlan {
        let mut applicable: BTreeSet<String> = index.public_domains().clone();
        applicable.insert(request.candidate_composition_domain.clone());

        let mut resolved_owned_private = BTreeSet::new();
        if !index
            .public_domains()
            .contains(&request.candidate_composition_domain)
        {
            resolved_owned_private.insert(request.candidate_composition_domain.clone());
        }

        let mut excluded_only_domains = BTreeSet::new();
        for rec in index.audiences().values() {
            let in_closure = resolved_audiences.contains(&rec.audience_id)
                || !rec.aliases.is_disjoint(resolved_audiences);
            if in_closure {
                for dom in &rec.composition_domains {
                    applicable.insert(dom.clone());
                    if !index.public_domains().contains(dom) {
                        resolved_owned_private.insert(dom.clone());
                    }
                }
            } else if excluded_disjoint.contains(&rec.audience_id) {
                for dom in &rec.composition_domains {
                    if !index.public_domains().contains(dom) {
                        excluded_only_domains.insert(dom.clone());
                    }
                }
            }
        }

        // Explicit request watermark domains are always verified.
        match &request.watermark_check {
            HistoryWatermarkCheck::LedgerOnly => {}
            HistoryWatermarkCheck::AtLeastSnapshot(prev) => {
                for dom in prev.applicable_domain_heads().keys() {
                    applicable.insert(dom.clone());
                }
            }
            HistoryWatermarkCheck::RequireWatermarks(wms) => {
                for wm in wms {
                    applicable.insert(wm.domain_id.clone());
                }
            }
        }

        // Remove any domain that is ALSO applicable from excluded_only_domains.
        for dom in &applicable {
            excluded_only_domains.remove(dom);
        }

        // Expected or watermarked domains cannot be silently excluded when missing or
        // unhealthy, because verified-disjoint partitions can hold public disclosures
        // or targeted external imports.
        for dom in watermarks.keys().chain(ledger.expected_domains()) {
            let excluded_and_healthy = excluded_only_domains.contains(dom)
                && ledger
                    .partition(dom)
                    .is_some_and(|p| p.restore_state() == &PartitionRestoreState::Complete);
            if !excluded_and_healthy {
                applicable.insert(dom.clone());
            }
        }

        self.scan_mounted_partitions_for_visibility(
            index,
            ledger,
            resolved_audiences,
            &mut applicable,
        );

        for dom in &applicable {
            excluded_only_domains.remove(dom);
        }

        ApplicableDomainPlan {
            applicable,
            excluded_only: excluded_only_domains,
            resolved_owned_private,
        }
    }

    fn scan_mounted_partitions_for_visibility(
        &mut self,
        index: &OverlapIndex,
        ledger: &ProtectedHistoryLedger,
        resolved_audiences: &BTreeSet<String>,
        applicable: &mut BTreeSet<String>,
    ) {
        // Scan mounted partitions for any exposure visible to resolved_audiences
        // (including prior policy revisions, public disclosures, approved imports)
        // or referencing an unindexed audience.
        for (domain_id, partition) in ledger.partitions() {
            if !self.charge_work(1) {
                break;
            }
            for exp in partition.exposures() {
                if !self.charge_work(1) {
                    break;
                }
                if !matches!(exp.kind, ExposureKind::PublicDisclosure)
                    && !index.knows_identifier(&exp.audience_id)
                {
                    self.reasons
                        .insert(HistoryResolutionReason::UnindexedExposureAudience {
                            domain_id: domain_id.clone(),
                            audience_id: exp.audience_id.clone(),
                        });
                }
                if let ExposureKind::ExternalImport {
                    scope: ExternalImportScope::Audiences { audiences },
                    ..
                } = &exp.kind
                {
                    for aud in audiences {
                        if !self.charge_work(1) {
                            break;
                        }
                        if !index.knows_identifier(aud) {
                            self.reasons.insert(
                                HistoryResolutionReason::UnindexedExposureAudience {
                                    domain_id: domain_id.clone(),
                                    audience_id: aud.clone(),
                                },
                            );
                        }
                    }
                }
                if is_exposure_visible(exp, resolved_audiences) {
                    applicable.insert(domain_id.clone());
                }
            }
        }
    }

    fn charge_partition_budgets(&mut self, partition: &LedgerPartition) -> bool {
        if !self.charge_work(u64::try_from(partition.exposures().len()).unwrap_or(u64::MAX)) {
            return false;
        }
        for exp in partition.exposures() {
            if !self.charge_bytes(estimate_exposure_bytes(exp)) {
                return false;
            }
        }
        true
    }

    fn verify_excluded_partitions(
        &mut self,
        ledger: &ProtectedHistoryLedger,
        excluded_only: &BTreeSet<String>,
        watermarks: &BTreeMap<String, Vec<DomainWatermark>>,
    ) -> Result<(), HistoryError> {
        for domain_id in excluded_only {
            if !ledger.expected_domains().contains(domain_id) && !watermarks.contains_key(domain_id)
            {
                continue;
            }
            if !self.charge_work(1) {
                break;
            }
            let Some(partition) = ledger.partition(domain_id) else {
                self.reasons
                    .insert(HistoryResolutionReason::MissingLedgerPartition {
                        domain_id: domain_id.clone(),
                    });
                continue;
            };
            if !self.charge_partition_budgets(partition) {
                break;
            }
            let verification = verify_partition_chain(partition)?;
            if let Some((expected_sequence, observed_sequence)) = verification.first_gap {
                self.reasons
                    .insert(HistoryResolutionReason::ExposureSequenceGap {
                        domain_id: domain_id.clone(),
                        expected_sequence,
                        observed_sequence,
                    });
            }
            if !verification.head_matches_claimed {
                self.reasons
                    .insert(HistoryResolutionReason::CorruptedDomainHead {
                        domain_id: domain_id.clone(),
                    });
            }
            if let Some(domain_wms) = watermarks.get(domain_id) {
                check_domain_watermarks(domain_id, &verification, domain_wms, &mut self.reasons);
            }
        }
        Ok(())
    }

    fn verify_and_collect_exposures(
        &mut self,
        ledger: &ProtectedHistoryLedger,
        domain_plan: &ApplicableDomainPlan,
        resolved_audiences: &BTreeSet<String>,
        watermarks: &BTreeMap<String, Vec<DomainWatermark>>,
    ) -> Result<
        (
            BTreeMap<String, DomainHeadBinding>,
            Vec<PriorExposureRecord>,
        ),
        HistoryError,
    > {
        let mut heads = BTreeMap::new();
        let mut included = Vec::new();

        for domain_id in &domain_plan.applicable {
            if !self.charge_work(1) {
                break;
            }
            let Some(partition) = ledger.partition(domain_id) else {
                self.reasons
                    .insert(HistoryResolutionReason::MissingLedgerPartition {
                        domain_id: domain_id.clone(),
                    });
                continue;
            };

            match partition.restore_state() {
                PartitionRestoreState::Complete => {}
                PartitionRestoreState::IncompleteRestore {
                    expected_sequence,
                    restored_sequence,
                } => {
                    self.reasons
                        .insert(HistoryResolutionReason::IncompleteRestore {
                            domain_id: domain_id.clone(),
                            expected_sequence: *expected_sequence,
                            restored_sequence: *restored_sequence,
                        });
                }
                PartitionRestoreState::Unavailable { detail } => {
                    self.reasons
                        .insert(HistoryResolutionReason::HistoryUnavailable {
                            domain_id: domain_id.clone(),
                            detail: detail.clone(),
                        });
                }
            }

            if !self.charge_partition_budgets(partition) {
                break;
            }
            let verification = verify_partition_chain(partition)?;
            if let Some((expected_sequence, observed_sequence)) = verification.first_gap {
                self.reasons
                    .insert(HistoryResolutionReason::ExposureSequenceGap {
                        domain_id: domain_id.clone(),
                        expected_sequence,
                        observed_sequence,
                    });
            }
            if !verification.head_matches_claimed {
                self.reasons
                    .insert(HistoryResolutionReason::CorruptedDomainHead {
                        domain_id: domain_id.clone(),
                    });
            }

            if let Some(domain_wms) = watermarks.get(domain_id) {
                check_domain_watermarks(domain_id, &verification, domain_wms, &mut self.reasons);
            }

            for exp in partition.exposures() {
                if !is_exposure_visible(exp, resolved_audiences) {
                    if domain_plan.resolved_owned_private.contains(domain_id)
                        && matches!(
                            exp.kind,
                            ExposureKind::FullDisclosure | ExposureKind::RestrictedAggregate { .. }
                        )
                    {
                        self.reasons
                            .insert(HistoryResolutionReason::AmbiguousAudienceOverlap {
                                audience_id: exp.audience_id.clone(),
                                detail: format!(
                                    "non-public exposure {:?} in private composition domain {domain_id:?} belongs to audience outside resolved closure",
                                    exp.exposure_id
                                ),
                            });
                    }
                    continue;
                }
                check_exposure_integrity(domain_id, exp, &mut self.reasons);
                if included.len() >= self.limits.max_cells {
                    self.reasons
                        .insert(HistoryResolutionReason::AnalysisBudgetExhausted {
                            limit: "maxCells",
                            observed: u64::try_from(included.len().saturating_add(1))
                                .unwrap_or(u64::MAX),
                            max: u64::try_from(self.limits.max_cells).unwrap_or(u64::MAX),
                        });
                    break;
                }
                included.push(exp.clone());
            }

            heads.insert(
                domain_id.clone(),
                DomainHeadBinding {
                    domain_id: domain_id.clone(),
                    head_sequence: verification.head_sequence,
                    head_digest: verification.head_digest,
                    exposure_count: u64::try_from(partition.exposures().len()).unwrap_or(u64::MAX),
                },
            );
        }

        self.verify_excluded_partitions(ledger, &domain_plan.excluded_only, watermarks)?;

        Ok((heads, included))
    }
}

struct ApplicableDomainPlan {
    applicable: BTreeSet<String>,
    excluded_only: BTreeSet<String>,
    resolved_owned_private: BTreeSet<String>,
}

struct ChainVerification {
    contiguous: bool,
    first_gap: Option<(u64, u64)>,
    head_sequence: u64,
    head_digest: String,
    head_matches_claimed: bool,
    digests_by_sequence: BTreeMap<u64, String>,
}

fn verify_partition_chain(partition: &LedgerPartition) -> Result<ChainVerification, HistoryError> {
    let mut head_digest = genesis_domain_head_digest(&partition.domain_id)?;
    let mut digests_by_sequence = BTreeMap::from([(0u64, head_digest.clone())]);
    let mut expected_seq = 1u64;
    let mut first_gap = None;
    let mut all_domains_match = true;

    for exp in &partition.exposures {
        if exp.domain_id != partition.domain_id {
            all_domains_match = false;
        }
        if exp.sequence != expected_seq && first_gap.is_none() {
            first_gap = Some((expected_seq, exp.sequence));
        }
        let exp_digest = exp.canonical_digest()?;
        head_digest = chain_domain_head_digest(
            &partition.domain_id,
            &head_digest,
            exp.sequence,
            &exp_digest,
        )?;
        digests_by_sequence.insert(exp.sequence, head_digest.clone());
        expected_seq = expected_seq.saturating_add(1);
    }

    let head_sequence = partition.exposures.last().map_or(0, |e| e.sequence);
    let contiguous = first_gap.is_none();
    let head_matches_claimed = contiguous
        && all_domains_match
        && head_sequence == partition.claimed_head_sequence
        && head_digest == partition.claimed_head_digest;

    Ok(ChainVerification {
        contiguous,
        first_gap,
        head_sequence,
        head_digest,
        head_matches_claimed,
        digests_by_sequence,
    })
}

fn check_domain_watermarks(
    domain_id: &str,
    verification: &ChainVerification,
    watermarks: &[DomainWatermark],
    reasons: &mut BTreeSet<HistoryResolutionReason>,
) {
    for wm in watermarks {
        if verification.head_sequence < wm.min_expected_sequence {
            reasons.insert(HistoryResolutionReason::UnexplainedHistoryDrop {
                domain_id: domain_id.to_owned(),
                expected_min_sequence: wm.min_expected_sequence,
                observed_sequence: verification.head_sequence,
            });
        } else if let Some(expected_digest) = &wm.expected_head_digest {
            let observed_at_wm = verification
                .digests_by_sequence
                .get(&wm.min_expected_sequence);
            if observed_at_wm.map(String::as_str) != Some(expected_digest.as_str()) {
                reasons.insert(HistoryResolutionReason::WatermarkHistoryDivergence {
                    domain_id: domain_id.to_owned(),
                    watermark_sequence: wm.min_expected_sequence,
                });
            }
        }
    }
}

fn check_exposure_integrity(
    domain_id: &str,
    exp: &PriorExposureRecord,
    reasons: &mut BTreeSet<HistoryResolutionReason>,
) {
    let missing_witness = matches!(exp.witness, WitnessAvailability::Missing { .. })
        || (matches!(exp.kind, ExposureKind::RestrictedAggregate { .. })
            && matches!(exp.witness, WitnessAvailability::NotRequired));
    if missing_witness {
        reasons.insert(HistoryResolutionReason::MissingExposureWitness {
            domain_id: domain_id.to_owned(),
            exposure_id: exp.exposure_id.clone(),
        });
    }
    if let ExposureKind::ExternalImport {
        approval: ExternalImportApproval::Unverified { .. },
        ..
    } = &exp.kind
    {
        reasons.insert(HistoryResolutionReason::UnverifiedExternalImport {
            domain_id: domain_id.to_owned(),
            exposure_id: exp.exposure_id.clone(),
        });
    }
}

fn has_unindexed_exposure_audience(index: &OverlapIndex, exp: &PriorExposureRecord) -> bool {
    if !matches!(exp.kind, ExposureKind::PublicDisclosure)
        && !index.knows_identifier(&exp.audience_id)
    {
        return true;
    }
    if let ExposureKind::ExternalImport {
        scope: ExternalImportScope::Audiences { audiences },
        ..
    } = &exp.kind
    {
        return audiences.iter().any(|aud| !index.knows_identifier(aud));
    }
    false
}

fn partition_matches_watermark(verification: &ChainVerification, wm: &DomainWatermark) -> bool {
    verification.head_sequence >= wm.min_expected_sequence
        && wm.expected_head_digest.as_ref().is_none_or(|expected| {
            verification
                .digests_by_sequence
                .get(&wm.min_expected_sequence)
                .map(String::as_str)
                == Some(expected.as_str())
        })
}

fn check_index_and_domain_set_freshness(
    descriptor: &ProtectedSnapshotDescriptor,
    current_index: &OverlapIndex,
    current_ledger: &ProtectedHistoryLedger,
    reasons: &mut BTreeSet<StalenessReason>,
) -> Result<(), HistoryError> {
    if current_index.generation() != descriptor.overlap_index_generation {
        reasons.insert(StalenessReason::OverlapIndexGenerationChanged {
            snapshot_generation: descriptor.overlap_index_generation,
            current_generation: current_index.generation(),
        });
    }
    if let Some(min_gen) = current_ledger.min_expected_overlap_generation
        && descriptor.overlap_index_generation < min_gen
    {
        reasons.insert(StalenessReason::OverlapIndexGenerationChanged {
            snapshot_generation: descriptor.overlap_index_generation,
            current_generation: min_gen,
        });
    }
    if current_index.index_digest() != descriptor.overlap_index_digest {
        reasons.insert(StalenessReason::OverlapIndexDigestChanged {
            snapshot_digest: descriptor.overlap_index_digest.clone(),
            current_digest: current_index.index_digest().to_owned(),
        });
    }
    for pub_dom in current_index.public_domains() {
        if !descriptor.applicable_domain_heads.contains_key(pub_dom) {
            reasons.insert(StalenessReason::ApplicableDomainSetChanged {
                added_domain_id: pub_dom.clone(),
            });
        }
    }
    let excluded_only_domains = compute_excluded_only_domains(current_index, descriptor);
    let mut checked_excluded = BTreeSet::new();
    for dom in current_ledger
        .expected_domains()
        .iter()
        .chain(current_ledger.watermarks().keys())
    {
        if descriptor.applicable_domain_heads.contains_key(dom) {
            continue;
        }
        if !excluded_only_domains.contains(dom) {
            reasons.insert(StalenessReason::ApplicableDomainSetChanged {
                added_domain_id: dom.clone(),
            });
            continue;
        }
        if !checked_excluded.insert(dom.clone()) {
            continue;
        }
        let Some(part) = current_ledger.partition(dom) else {
            reasons.insert(StalenessReason::DomainPartitionMissing {
                domain_id: dom.clone(),
            });
            continue;
        };
        if part.restore_state() != &PartitionRestoreState::Complete {
            reasons.insert(StalenessReason::DomainPartitionUnhealthy {
                domain_id: dom.clone(),
            });
            continue;
        }
        let verification = verify_partition_chain(part)?;
        let watermark_ok = current_ledger
            .watermarks()
            .get(dom)
            .is_none_or(|wm| partition_matches_watermark(&verification, wm));
        if !verification.contiguous || !verification.head_matches_claimed || !watermark_ok {
            reasons.insert(StalenessReason::DomainPartitionUnhealthy {
                domain_id: dom.clone(),
            });
        }
    }
    for (domain_id, partition) in current_ledger.partitions() {
        if descriptor.applicable_domain_heads.contains_key(domain_id) {
            continue;
        }
        let becomes_applicable = partition.exposures().iter().any(|exp| {
            is_exposure_visible(exp, &descriptor.resolved_audiences)
                || has_unindexed_exposure_audience(current_index, exp)
        });
        if becomes_applicable {
            reasons.insert(StalenessReason::ApplicableDomainSetChanged {
                added_domain_id: domain_id.clone(),
            });
        }
    }
    Ok(())
}

fn check_bound_domain_heads_freshness(
    descriptor: &ProtectedSnapshotDescriptor,
    current_ledger: &ProtectedHistoryLedger,
    reasons: &mut BTreeSet<StalenessReason>,
) -> Result<(), HistoryError> {
    for (domain_id, bound) in &descriptor.applicable_domain_heads {
        let Some(part) = current_ledger.partition(domain_id) else {
            reasons.insert(StalenessReason::DomainPartitionMissing {
                domain_id: domain_id.clone(),
            });
            continue;
        };
        if part.restore_state() != &PartitionRestoreState::Complete {
            reasons.insert(StalenessReason::DomainPartitionUnhealthy {
                domain_id: domain_id.clone(),
            });
            continue;
        }
        let verification = verify_partition_chain(part)?;
        let watermark_ok = current_ledger
            .watermarks()
            .get(domain_id)
            .is_none_or(|wm| partition_matches_watermark(&verification, wm));
        let head_matches = verification.contiguous
            && verification.head_matches_claimed
            && verification.head_sequence == bound.head_sequence
            && verification.head_digest == bound.head_digest
            && watermark_ok;
        if !head_matches {
            reasons.insert(StalenessReason::DomainHeadChanged {
                domain_id: domain_id.clone(),
                snapshot_sequence: bound.head_sequence,
                current_sequence: verification.head_sequence,
            });
        }
    }
    Ok(())
}

fn compute_excluded_only_domains(
    index: &OverlapIndex,
    descriptor: &ProtectedSnapshotDescriptor,
) -> BTreeSet<String> {
    let mut excluded_only = BTreeSet::new();
    let mut non_excluded = BTreeSet::new();
    for rec in index.audiences().values() {
        let is_excluded = descriptor
            .excluded_disjoint_audiences
            .contains(&rec.audience_id);
        for dom in &rec.composition_domains {
            if index.public_domains().contains(dom)
                || descriptor.applicable_domain_heads.contains_key(dom)
            {
                continue;
            }
            if is_excluded {
                excluded_only.insert(dom.clone());
            } else {
                non_excluded.insert(dom.clone());
            }
        }
    }
    for dom in &non_excluded {
        excluded_only.remove(dom);
    }
    excluded_only
}

fn edge_endpoints(edge: &OverlapEdge) -> (&str, &str) {
    match edge {
        OverlapEdge::Alias {
            from_audience,
            to_audience,
        }
        | OverlapEdge::Forwarding {
            from_audience,
            to_audience,
        } => (from_audience.as_str(), to_audience.as_str()),
        OverlapEdge::Collusion {
            audience_a,
            audience_b,
            ..
        }
        | OverlapEdge::Ambiguous {
            audience_a,
            audience_b,
            ..
        } => (audience_a.as_str(), audience_b.as_str()),
    }
}

fn is_exposure_visible(exp: &PriorExposureRecord, resolved_audiences: &BTreeSet<String>) -> bool {
    match &exp.kind {
        ExposureKind::PublicDisclosure => true,
        ExposureKind::FullDisclosure | ExposureKind::RestrictedAggregate { .. } => {
            resolved_audiences.contains(&exp.audience_id)
        }
        ExposureKind::ExternalImport { scope, .. } => match scope {
            ExternalImportScope::GlobalPublic => true,
            ExternalImportScope::Audiences { audiences } => {
                resolved_audiences.contains(&exp.audience_id)
                    || !audiences.is_disjoint(resolved_audiences)
            }
        },
    }
}

struct OverlapGraphs {
    forward_adj: BTreeMap<String, BTreeSet<String>>,
    backward_adj: BTreeMap<String, BTreeSet<String>>,
}

fn build_overlap_graphs(
    index: &OverlapIndex,
    target_audience: &str,
    candidate_composition_domain: &str,
) -> OverlapGraphs {
    let mut symmetric: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_collusion_group: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut by_private_domain: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for rec in index.audiences().values() {
        symmetric.entry(rec.audience_id.clone()).or_default();
        for alias in &rec.aliases {
            add_bidirectional(&mut symmetric, &rec.audience_id, alias);
        }
        for group in &rec.collusion_groups {
            by_collusion_group
                .entry(group.as_str())
                .or_default()
                .push(rec.audience_id.as_str());
        }
        for dom in &rec.composition_domains {
            if !index.public_domains().contains(dom) {
                by_private_domain
                    .entry(dom.as_str())
                    .or_default()
                    .push(rec.audience_id.as_str());
            }
        }
    }
    if !index
        .public_domains()
        .contains(candidate_composition_domain)
    {
        by_private_domain
            .entry(candidate_composition_domain)
            .or_default()
            .push(target_audience);
    }

    connect_cliques(&mut symmetric, by_collusion_group.values());
    connect_cliques(&mut symmetric, by_private_domain.values());

    let mut forward_adj = symmetric.clone();
    let mut backward_adj = symmetric;

    for edge in index.edges() {
        match edge {
            OverlapEdge::Alias {
                from_audience,
                to_audience,
            } => {
                add_bidirectional(&mut forward_adj, from_audience, to_audience);
                add_bidirectional(&mut backward_adj, from_audience, to_audience);
            }
            OverlapEdge::Collusion {
                audience_a,
                audience_b,
                ..
            } => {
                add_bidirectional(&mut forward_adj, audience_a, audience_b);
                add_bidirectional(&mut backward_adj, audience_a, audience_b);
            }
            OverlapEdge::Forwarding {
                from_audience,
                to_audience,
            } => {
                // Phase 1 follows forwarding forward (`from -> to`) to find downstream recipients;
                // Phase 2 follows forwarding backward (`to -> from`) to collect upstream history.
                forward_adj
                    .entry(from_audience.clone())
                    .or_default()
                    .insert(to_audience.clone());
                backward_adj
                    .entry(to_audience.clone())
                    .or_default()
                    .insert(from_audience.clone());
            }
            OverlapEdge::Ambiguous { .. } => {}
        }
    }

    OverlapGraphs {
        forward_adj,
        backward_adj,
    }
}

fn connect_cliques<'a>(
    adj: &mut BTreeMap<String, BTreeSet<String>>,
    groups: impl Iterator<Item = &'a Vec<&'a str>>,
) {
    for members in groups {
        if let Some((&first, rest)) = members.split_first() {
            // Connecting every member bidirectionally to `first` yields the exact same
            // connected component in O(m) edges instead of O(m^2).
            for &other in rest {
                add_bidirectional(adj, first, other);
            }
        }
    }
}

fn add_bidirectional(adj: &mut BTreeMap<String, BTreeSet<String>>, a: &str, b: &str) {
    adj.entry(a.to_owned()).or_default().insert(b.to_owned());
    adj.entry(b.to_owned()).or_default().insert(a.to_owned());
}

fn collect_watermarks(
    ledger: &ProtectedHistoryLedger,
    check: &HistoryWatermarkCheck,
) -> BTreeMap<String, Vec<DomainWatermark>> {
    let mut map: BTreeMap<String, Vec<DomainWatermark>> = BTreeMap::new();
    for (dom, wm) in ledger.watermarks() {
        map.entry(dom.clone()).or_default().push(wm.clone());
    }
    match check {
        HistoryWatermarkCheck::LedgerOnly => {}
        HistoryWatermarkCheck::AtLeastSnapshot(prev) => {
            for (dom, head) in prev.applicable_domain_heads() {
                map.entry(dom.clone()).or_default().push(DomainWatermark {
                    domain_id: dom.clone(),
                    min_expected_sequence: head.head_sequence,
                    expected_head_digest: Some(head.head_digest.clone()),
                });
            }
        }
        HistoryWatermarkCheck::RequireWatermarks(wms) => {
            for wm in wms {
                map.entry(wm.domain_id.clone())
                    .or_default()
                    .push(wm.clone());
            }
        }
    }
    map
}

fn estimate_source_field_bytes(field: &SourceFieldRef) -> usize {
    std::mem::size_of::<SourceFieldRef>()
        .saturating_add(field.relation.len())
        .saturating_add(field.field_id.len())
}

fn estimate_stable_reference_bytes(reference: &StableReference) -> usize {
    let mut bytes = std::mem::size_of::<StableReference>()
        .saturating_add(reference.domain.len())
        .saturating_add(reference.label.len())
        .saturating_add(reference.value_fingerprint.as_ref().map_or(0, String::len));
    for field in &reference.source_fields {
        bytes = bytes.saturating_add(estimate_source_field_bytes(field));
    }
    bytes
}

fn estimate_release_summary_bytes(summary: &PriorReleaseSummary) -> usize {
    let mut bytes = std::mem::size_of::<PriorReleaseSummary>()
        .saturating_add(summary.release_id.len())
        .saturating_add(summary.dataset_id.len());
    for field in &summary.exposed_fields {
        bytes = bytes.saturating_add(estimate_source_field_bytes(field));
    }
    for field in &summary.exposed_quasi_fields {
        bytes = bytes.saturating_add(estimate_source_field_bytes(field));
    }
    for domain in &summary.exposed_domains {
        bytes = bytes
            .saturating_add(std::mem::size_of::<String>())
            .saturating_add(domain.len());
    }
    for reference in &summary.stable_references {
        bytes = bytes.saturating_add(estimate_stable_reference_bytes(reference));
    }
    bytes
}

fn estimate_exposure_kind_bytes(kind: &ExposureKind) -> usize {
    match kind {
        ExposureKind::PublicDisclosure | ExposureKind::FullDisclosure => 0,
        ExposureKind::RestrictedAggregate {
            membership_witness_id,
        } => membership_witness_id.len(),
        ExposureKind::ExternalImport {
            source_publisher,
            approval,
            scope,
        } => {
            let approval_bytes = match approval {
                ExternalImportApproval::Approved {
                    approval_id,
                    approved_by,
                } => approval_id.len().saturating_add(approved_by.len()),
                ExternalImportApproval::Unverified { detail } => detail.len(),
            };
            let scope_bytes = match scope {
                ExternalImportScope::GlobalPublic => 0,
                ExternalImportScope::Audiences { audiences } => {
                    audiences.iter().fold(0usize, |acc, aud| {
                        acc.saturating_add(std::mem::size_of::<String>())
                            .saturating_add(aud.len())
                    })
                }
            };
            source_publisher
                .len()
                .saturating_add(approval_bytes)
                .saturating_add(scope_bytes)
        }
    }
}

fn estimate_witness_bytes(witness: &WitnessAvailability) -> usize {
    match witness {
        WitnessAvailability::Present { witness_digest } => witness_digest.len(),
        WitnessAvailability::NotRequired => 0,
        WitnessAvailability::Missing { detail } => detail.len(),
    }
}

fn estimate_exposure_bytes(exp: &PriorExposureRecord) -> usize {
    std::mem::size_of::<PriorExposureRecord>()
        .saturating_add(exp.exposure_id.len())
        .saturating_add(exp.domain_id.len())
        .saturating_add(exp.decision_id.len())
        .saturating_add(exp.audience_id.len())
        .saturating_add(exp.policy_id.len())
        .saturating_add(exp.artifact_name.len())
        .saturating_add(exp.byte_digest.len())
        .saturating_add(estimate_exposure_kind_bytes(&exp.kind))
        .saturating_add(estimate_witness_bytes(&exp.witness))
        .saturating_add(
            exp.release_summary
                .as_ref()
                .map_or(0, estimate_release_summary_bytes),
        )
}

fn edge_mentions(edge: &OverlapEdge, identifier: &str) -> bool {
    match edge {
        OverlapEdge::Alias {
            from_audience,
            to_audience,
        }
        | OverlapEdge::Forwarding {
            from_audience,
            to_audience,
        } => from_audience == identifier || to_audience == identifier,
        OverlapEdge::Collusion {
            audience_a,
            audience_b,
            ..
        }
        | OverlapEdge::Ambiguous {
            audience_a,
            audience_b,
            ..
        } => audience_a == identifier || audience_b == identifier,
    }
}

fn validate_id(field: &'static str, value: &str) -> Result<(), HistoryError> {
    if value.trim().is_empty() || value.as_bytes().contains(&0) {
        return Err(HistoryError::InvalidIdentifier {
            field,
            detail: "must be non-empty without NUL bytes".to_owned(),
        });
    }
    Ok(())
}

fn validate_audience_record(rec: &AudienceRecord) -> Result<(), HistoryError> {
    validate_id("audienceId", &rec.audience_id)?;
    for alias in &rec.aliases {
        validate_id("aliases[]", alias)?;
    }
    for dom in &rec.composition_domains {
        validate_id("compositionDomains[]", dom)?;
    }
    for grp in &rec.collusion_groups {
        validate_id("collusionGroups[]", grp)?;
    }
    for ns in &rec.policy_namespaces {
        validate_id("policyNamespaces[]", ns)?;
    }
    match &rec.separation {
        SeparationEvidence::VerifiedDisjoint {
            attestation_id,
            attested_by,
        } => {
            validate_id("separation.attestationId", attestation_id)?;
            validate_id("separation.attestedBy", attested_by)?;
        }
        SeparationEvidence::PolicyNamespaceOnly { namespace } => {
            validate_id("separation.namespace", namespace)?;
        }
        SeparationEvidence::Ambiguous { detail } => {
            validate_id("separation.detail", detail)?;
        }
    }
    Ok(())
}

fn validate_overlap_edge(edge: &OverlapEdge) -> Result<(), HistoryError> {
    match edge {
        OverlapEdge::Alias {
            from_audience,
            to_audience,
        }
        | OverlapEdge::Forwarding {
            from_audience,
            to_audience,
        } => {
            validate_id("edge.fromAudience", from_audience)?;
            validate_id("edge.toAudience", to_audience)?;
        }
        OverlapEdge::Collusion {
            audience_a,
            audience_b,
            basis,
        } => {
            validate_id("edge.audienceA", audience_a)?;
            validate_id("edge.audienceB", audience_b)?;
            validate_id("edge.basis", basis)?;
        }
        OverlapEdge::Ambiguous {
            audience_a,
            audience_b,
            detail,
        } => {
            validate_id("edge.audienceA", audience_a)?;
            validate_id("edge.audienceB", audience_b)?;
            validate_id("edge.detail", detail)?;
        }
    }
    Ok(())
}

fn validate_exposure_record(exp: &PriorExposureRecord) -> Result<(), HistoryError> {
    validate_id("exposureId", &exp.exposure_id)?;
    validate_id("domainId", &exp.domain_id)?;
    validate_id("decisionId", &exp.decision_id)?;
    validate_id("audienceId", &exp.audience_id)?;
    validate_id("policyId", &exp.policy_id)?;
    validate_id("artifactName", &exp.artifact_name)?;
    validate_id("byteDigest", &exp.byte_digest)?;
    if exp.policy_revision == 0 {
        return Err(HistoryError::InvalidPolicyRevision);
    }
    match &exp.kind {
        ExposureKind::PublicDisclosure | ExposureKind::FullDisclosure => {}
        ExposureKind::RestrictedAggregate {
            membership_witness_id,
        } => {
            validate_id("kind.membershipWitnessId", membership_witness_id)?;
        }
        ExposureKind::ExternalImport {
            source_publisher,
            approval,
            scope,
        } => {
            validate_id("kind.sourcePublisher", source_publisher)?;
            match approval {
                ExternalImportApproval::Approved {
                    approval_id,
                    approved_by,
                } => {
                    validate_id("kind.approval.approvalId", approval_id)?;
                    validate_id("kind.approval.approvedBy", approved_by)?;
                }
                ExternalImportApproval::Unverified { detail } => {
                    validate_id("kind.approval.detail", detail)?;
                }
            }
            if let ExternalImportScope::Audiences { audiences } = scope {
                for audience in audiences {
                    validate_id("kind.scope.audiences[]", audience)?;
                }
            }
        }
    }
    match &exp.witness {
        WitnessAvailability::Present { witness_digest } => {
            validate_id("witness.witnessDigest", witness_digest)?;
        }
        WitnessAvailability::NotRequired => {}
        WitnessAvailability::Missing { detail } => {
            validate_id("witness.detail", detail)?;
        }
    }
    Ok(())
}

fn validate_watermark(wm: &DomainWatermark) -> Result<(), HistoryError> {
    validate_id("watermark.domainId", &wm.domain_id)?;
    if let Some(digest) = &wm.expected_head_digest {
        validate_id("watermark.expectedHeadDigest", digest)?;
    }
    Ok(())
}

fn validate_query_request(req: &HistoryQueryRequest) -> Result<(), HistoryError> {
    validate_id("targetAudience", &req.target_audience)?;
    validate_id("policyId", &req.policy_id)?;
    validate_id(
        "candidateCompositionDomain",
        &req.candidate_composition_domain,
    )?;
    validate_id("candidateArtifactName", &req.candidate_artifact_name)?;
    if req.policy_revision == 0 {
        return Err(HistoryError::InvalidPolicyRevision);
    }
    if let HistoryWatermarkCheck::RequireWatermarks(wms) = &req.watermark_check {
        for wm in wms {
            validate_watermark(wm)?;
        }
    }
    Ok(())
}

fn genesis_domain_head_digest(domain_id: &str) -> Result<String, HistoryError> {
    let val = json!({
        "domainId": domain_id,
        "sequence": 0,
        "kind": "genesis",
    });
    Ok(domain_digest_hex(DOMAIN_HEAD_DOMAIN, &val)?)
}

fn chain_domain_head_digest(
    domain_id: &str,
    prev_head_digest: &str,
    sequence: u64,
    exposure_digest: &str,
) -> Result<String, HistoryError> {
    let val = json!({
        "domainId": domain_id,
        "prevHeadDigest": prev_head_digest,
        "sequence": sequence,
        "exposureDigest": exposure_digest,
    });
    Ok(domain_digest_hex(DOMAIN_HEAD_DOMAIN, &val)?)
}

fn compute_overlap_index_digest(
    generation: u64,
    public_domains: &BTreeSet<String>,
    audiences: &BTreeMap<String, AudienceRecord>,
    edges: &BTreeSet<OverlapEdge>,
) -> Result<String, HistoryError> {
    let aud_list: Vec<&AudienceRecord> = audiences.values().collect();
    let edge_list: Vec<&OverlapEdge> = edges.iter().collect();
    let value: Value = json!({
        "generation": generation,
        "publicDomains": public_domains,
        "audiences": aud_list,
        "edges": edge_list,
    });
    Ok(domain_digest_hex(OVERLAP_INDEX_DOMAIN, &value)?)
}

fn compute_snapshot_digest(
    request: &HistoryQueryRequest,
    index: &OverlapIndex,
    resolved_audiences: &BTreeSet<String>,
    excluded_disjoint_audiences: &BTreeSet<String>,
    applicable_domain_heads: &BTreeMap<String, DomainHeadBinding>,
    included_exposure_ids: &BTreeSet<String>,
) -> Result<String, HistoryError> {
    let heads: Vec<&DomainHeadBinding> = applicable_domain_heads.values().collect();
    let value: Value = json!({
        "targetAudience": request.target_audience,
        "policyId": request.policy_id,
        "policyRevision": request.policy_revision,
        "overlapIndexGeneration": index.generation(),
        "overlapIndexDigest": index.index_digest(),
        "resolvedAudiences": resolved_audiences,
        "excludedDisjointAudiences": excluded_disjoint_audiences,
        "applicableDomainHeads": heads,
        "includedExposureIds": included_exposure_ids,
    });
    Ok(domain_digest_hex(HISTORY_SNAPSHOT_DOMAIN, &value)?)
}
