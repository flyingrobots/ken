//! Private canonical envelope and record codec for the protected transactional
//! publisher store (`ken.publisher-store/v1`, `RFC 12` §5, `U09`).
//!
//! Public privacy-sensitive types (`ReleaseDecision`, `PriorExposureRecord`,
//! `PriorExposureWitness`, `CheckedCellContributions`, `DeliveryIntentRecord`)
//! remain free of public `serde::Serialize`; this crate-private codec encodes
//! them strictly for restricted storage and re-verifies every invariant and
//! canonical digest upon decoding.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ken_canon::{canonicalize_value_jcs, decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use crate::v2::sha256_hex;

use super::super::authority::{
    AuthReason, QueryAccessState, ReleaseVerdict, TrustedPolicyRegistry,
};
use super::super::classifier::{DisclosureReason, PriorReleaseSummary};
use super::super::decision::record::ReleaseDecisionParts;
use super::super::decision::{
    AuthorizationSnapshotBinding, BranchValueBasis, CandidateCellPayload, DecisionPhase,
    DecisionReason, PriorExposureModeling, PriorExposureWitness, ProjectedIdentitiesBinding,
    ProtectedWitnessStore, ReleaseCoverageBinding, ReleaseDecision, SourceIdentitiesBinding,
    StagedCandidateInput, StagedSubjectBinding,
};
use super::super::history::{
    AudienceRecord, DomainHeadBinding, DomainWatermark, ExposureKind, HistoryResolutionReason,
    HistoryWatermarkCheck, LedgerPartition, OverlapEdge, OverlapIndex, OverlapIndexSpec,
    PartitionRestoreState, PriorExposureRecord, ProtectedHistoryLedger, WitnessAvailability,
};
use super::super::policy::{ReleaseMode, parse_release_policy_bytes};
use super::super::residual_classes::KnownUnitDisclosure;
use super::super::staging::{
    StagedCarrierKind, StagingBlockReason, SurfaceCategory, SurfaceViolationKind,
};
use super::super::unit_resolution::{
    CheckedCellContributions, ExactContributionBounds, ProtectedUnitKey, ProtectionUnitSpec,
    UnitKeyValue, UnitResolutionReason,
};
use super::error::StoreError;
use super::records::{
    CommitCandidateInput, CommittedDecisionEntry, CommittedRequestBinding, DeliveryAttemptRecord,
    DeliveryIntentRecord, DeliveryIntentState, POLICY_REGISTRY_DOMAIN, PREFLIGHT_CANDIDATE_DOMAIN,
    PUBLISHER_STORE_FORMAT_VERSION, PUBLISHER_STORE_MAGIC,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SealedEnvelope<T> {
    pub magic: String,
    pub format_version: String,
    pub domain: String,
    pub payload: T,
    pub envelope_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HeadPayload {
    pub store_id: String,
    pub generation: u64,
    pub state_digest: String,
    pub tx_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TxPayload {
    pub store_id: String,
    pub generation: u64,
    pub prev_generation: Option<u64>,
    pub prev_state_digest: Option<String>,
    pub prev_tx_digest: Option<String>,
    pub operation: String,
    pub request_id: Option<String>,
    pub decision_id: Option<String>,
    pub delivery_intent_id: Option<String>,
    pub advanced_domains: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredPolicyEntry {
    pub policy_id: String,
    pub revision: u64,
    pub policy_digest: String,
    pub policy_json: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredOverlapIndex {
    pub generation: u64,
    pub index_digest: String,
    pub public_domains: BTreeSet<String>,
    pub audiences: Vec<AudienceRecord>,
    pub edges: Vec<OverlapEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredExposureRecord {
    pub exposure_id: String,
    pub domain_id: String,
    pub sequence: u64,
    pub decision_id: String,
    pub audience_id: String,
    pub policy_id: String,
    pub policy_revision: u64,
    pub mode: ReleaseMode,
    pub kind: ExposureKind,
    pub artifact_name: String,
    pub byte_digest: String,
    pub witness: WitnessAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_summary: Option<PriorReleaseSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredPartition {
    pub domain_id: String,
    pub claimed_head_sequence: u64,
    pub claimed_head_digest: String,
    pub restore_state: PartitionRestoreState,
    pub exposures: Vec<StoredExposureRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredLedger {
    pub partitions: BTreeMap<String, StoredPartition>,
    pub expected_domains: BTreeSet<String>,
    pub watermarks: BTreeMap<String, DomainWatermark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_expected_overlap_generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StoredUnitKeyValue {
    String { value: String },
    ExactInt { value: String },
    Bool { value: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredUnitKey {
    pub domain: String,
    pub components: Vec<StoredUnitKeyValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredUnitContribution {
    pub unit: StoredUnitKey,
    pub amount_minor_units: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredCheckedCell {
    pub cell_id: String,
    pub cut_digest: String,
    pub measure_name: String,
    pub time_basis: String,
    pub unit_spec: ProtectionUnitSpec,
    pub min_distinct_units: u64,
    pub min_minor_units: String,
    pub max_minor_units: String,
    pub contributions: Vec<StoredUnitContribution>,
    pub input_record_count: usize,
    pub preaggregated_unit_count: usize,
    pub map_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredKnownUnit {
    pub unit: StoredUnitKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_contribution_minor_units: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StoredExposureModeling {
    RestrictedCells {
        cells: Vec<StoredCheckedCell>,
        known_units: Vec<StoredKnownUnit>,
    },
    DisclosedKnownUnits {
        known_units: Vec<StoredKnownUnit>,
        auxiliary_cells: Vec<StoredCheckedCell>,
    },
    UnrelatedToMeasure {
        attestation_id: String,
        attested_by: String,
        measure_name: String,
        unit_spec: ProtectionUnitSpec,
        time_basis: String,
        cut_digest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredWitness {
    pub witness_id: String,
    pub exposure_id: String,
    pub witness_digest: String,
    pub modeling: StoredExposureModeling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredDecisionEntry {
    pub decision_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_subject_digest: Option<String>,
    pub phase: DecisionPhase,
    pub verdict: ReleaseVerdict,
    pub request_id: String,
    pub principal: String,
    pub destination: String,
    pub audience: String,
    pub purpose: String,
    pub release_mode: ReleaseMode,
    pub policy_id: String,
    pub policy_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_snapshot: Option<AuthorizationSnapshotBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_identities: Option<SourceIdentitiesBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_identities: Option<ProjectedIdentitiesBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_outcome: Option<ReleaseCoverageBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_inventory_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_subject: Option<StagedSubjectBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap_index_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap_index_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_snapshot_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered_domain_heads_read: Option<Vec<DomainHeadBinding>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_partition_digest: Option<String>,
    pub deny_reasons: Vec<StoredDecisionReason>,
    pub review_reasons: Vec<StoredDecisionReason>,
    pub committed_generation: u64,
    pub recorded_at_epoch_secs: i64,
    pub exposure_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_intent_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredDeliveryIntent {
    pub intent_id: String,
    pub intent_digest: String,
    pub committed_generation: u64,
    pub request_id: String,
    pub decision_id: String,
    pub principal: String,
    pub destination: String,
    pub audience: String,
    pub purpose: String,
    pub policy_id: String,
    pub policy_revision: u64,
    pub policy_digest: String,
    pub release_mode: ReleaseMode,
    pub staged_candidate_digest: String,
    pub final_byte_digest: String,
    pub final_byte_len: usize,
    pub artifact_digest: String,
    pub distribution_digest: String,
    pub carrier_kind: StagedCarrierKind,
    pub applicable_domains: BTreeSet<String>,
    pub exposure_ids: BTreeSet<String>,
    pub state: DeliveryIntentState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StatePayload {
    pub store_id: String,
    pub generation: u64,
    pub publication_enabled: bool,
    pub policy_generation: u64,
    pub policy_registry_digest: String,
    pub trusted_issuers: BTreeSet<String>,
    pub policies: Vec<StoredPolicyEntry>,
    pub overlap_index: StoredOverlapIndex,
    pub ledger: StoredLedger,
    pub witnesses: BTreeMap<String, StoredWitness>,
    pub decisions: BTreeMap<String, StoredDecisionEntry>,
    pub delivery_intents: BTreeMap<String, StoredDeliveryIntent>,
    #[serde(default)]
    pub delivery_attempts: BTreeMap<String, Vec<DeliveryAttemptRecord>>,
    pub request_bindings: BTreeMap<String, CommittedRequestBinding>,
}

/// Decoded live in-memory representation of a committed store state generation.
#[derive(Debug, Clone)]
pub(crate) struct DecodedStoreState {
    pub store_id: String,
    pub generation: u64,
    pub publication_enabled: bool,
    pub policy_generation: u64,
    pub policy_registry_digest: String,
    pub policy_registry: TrustedPolicyRegistry,
    pub overlap_index: OverlapIndex,
    pub ledger: ProtectedHistoryLedger,
    pub witness_store: ProtectedWitnessStore,
    pub decisions: BTreeMap<String, CommittedDecisionEntry>,
    pub delivery_intents: BTreeMap<String, DeliveryIntentRecord>,
    pub delivery_attempts: BTreeMap<String, Vec<DeliveryAttemptRecord>>,
    pub request_bindings: BTreeMap<String, CommittedRequestBinding>,
}

/// Encodes `payload` into a domain-framed canonical JCS envelope and returns `(bytes, digest)`.
pub(crate) fn encode_envelope<T: Serialize>(
    domain: &str,
    payload: &T,
) -> Result<(Vec<u8>, String), StoreError> {
    let payload_value = serde_json::to_value(payload).map_err(|e| StoreError::CorruptedRecord {
        path: Path::new("<encode>").to_path_buf(),
        detail: format!("failed to serialize envelope payload: {e}"),
    })?;
    let digest = domain_digest_hex(domain, &payload_value)?;
    let env = SealedEnvelope {
        magic: PUBLISHER_STORE_MAGIC.to_owned(),
        format_version: PUBLISHER_STORE_FORMAT_VERSION.to_owned(),
        domain: domain.to_owned(),
        payload: payload_value,
        envelope_digest: digest.clone(),
    };
    let env_val = serde_json::to_value(&env).map_err(|e| StoreError::CorruptedRecord {
        path: Path::new("<encode>").to_path_buf(),
        detail: format!("failed to serialize sealed envelope: {e}"),
    })?;
    let bytes = canonicalize_value_jcs(&env_val)?;
    Ok((bytes, digest))
}

/// Strictly decodes and verifies a sealed envelope from `bytes`, rejecting trailing bytes,
/// duplicate keys, wrong magic/version/domain, or tampered digests.
pub(crate) fn decode_envelope<T: for<'de> Deserialize<'de>>(
    path: &Path,
    bytes: &[u8],
    expected_domain: &str,
) -> Result<(T, String), StoreError> {
    let value = decode_strict_json(bytes).map_err(|e| StoreError::CorruptedRecord {
        path: path.to_path_buf(),
        detail: format!("strict JSON decode failed: {e}"),
    })?;
    let raw: SealedEnvelope<JsonValue> =
        serde_json::from_value(value).map_err(|e| StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!("envelope schema mismatch: {e}"),
        })?;
    if raw.magic != PUBLISHER_STORE_MAGIC {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "invalid magic {:?}, expected {:?}",
                raw.magic, PUBLISHER_STORE_MAGIC
            ),
        });
    }
    if raw.format_version != PUBLISHER_STORE_FORMAT_VERSION {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "unsupported format version {:?}, expected {:?}",
                raw.format_version, PUBLISHER_STORE_FORMAT_VERSION
            ),
        });
    }
    if raw.domain != expected_domain {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "envelope domain {:?} disagreed with expected {:?}",
                raw.domain, expected_domain
            ),
        });
    }
    let recomputed = domain_digest_hex(expected_domain, &raw.payload)?;
    if recomputed != raw.envelope_digest {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "envelope digest mismatch: expected {}, recomputed {recomputed}",
                raw.envelope_digest
            ),
        });
    }
    let typed: T =
        serde_json::from_value(raw.payload).map_err(|e| StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!("envelope payload decode failed: {e}"),
        })?;
    Ok((typed, recomputed))
}

/// Computes the canonical digest of the trusted policy registry (issuers + all registered policies).
pub(crate) fn compute_policy_registry_digest(
    registry: &TrustedPolicyRegistry,
) -> Result<String, StoreError> {
    let entries: Vec<JsonValue> = registry
        .policies()
        .iter()
        .map(|((policy_id, revision), policy)| {
            json!({
                "policyId": policy_id,
                "revision": revision,
                "policyDigest": policy.policy_digest(),
            })
        })
        .collect();
    let payload = json!({
        "trustedIssuers": registry.trusted_issuers(),
        "policies": entries,
    });
    Ok(domain_digest_hex(POLICY_REGISTRY_DOMAIN, &payload)?)
}

/// Serializes an in-memory [`DecodedStoreState`] into its canonical on-disk [`StatePayload`].
pub(crate) fn encode_state_payload(state: &DecodedStoreState) -> StatePayload {
    let policies: Vec<StoredPolicyEntry> = state
        .policy_registry
        .policies()
        .iter()
        .map(|((policy_id, revision), policy)| StoredPolicyEntry {
            policy_id: policy_id.clone(),
            revision: *revision,
            policy_digest: policy.policy_digest().to_owned(),
            policy_json: policy.canonical_policy_json(),
        })
        .collect();

    let overlap_index = StoredOverlapIndex {
        generation: state.overlap_index.generation(),
        index_digest: state.overlap_index.index_digest().to_owned(),
        public_domains: state.overlap_index.public_domains().clone(),
        audiences: state.overlap_index.audiences().values().cloned().collect(),
        edges: state.overlap_index.edges().iter().cloned().collect(),
    };

    let partitions = state
        .ledger
        .partitions()
        .iter()
        .map(|(dom, part)| {
            let exposures = part
                .exposures()
                .iter()
                .map(encode_exposure_record)
                .collect();
            (
                dom.clone(),
                StoredPartition {
                    domain_id: part.domain_id().to_owned(),
                    claimed_head_sequence: part.claimed_head_sequence(),
                    claimed_head_digest: part.claimed_head_digest().to_owned(),
                    restore_state: part.restore_state().clone(),
                    exposures,
                },
            )
        })
        .collect();

    let ledger = StoredLedger {
        partitions,
        expected_domains: state.ledger.expected_domains().clone(),
        watermarks: state.ledger.watermarks().clone(),
        min_expected_overlap_generation: state.ledger.min_expected_overlap_generation(),
    };

    let mut witnesses = BTreeMap::new();
    for (exp_id, wit) in state.witness_store.witnesses() {
        witnesses.insert(exp_id.clone(), encode_witness(wit));
    }

    let mut decisions = BTreeMap::new();
    for (dec_id, entry) in &state.decisions {
        decisions.insert(dec_id.clone(), encode_decision_entry(entry));
    }

    let mut delivery_intents = BTreeMap::new();
    for (intent_id, intent) in &state.delivery_intents {
        delivery_intents.insert(intent_id.clone(), encode_delivery_intent(intent));
    }

    StatePayload {
        store_id: state.store_id.clone(),
        generation: state.generation,
        publication_enabled: state.publication_enabled,
        policy_generation: state.policy_generation,
        policy_registry_digest: state.policy_registry_digest.clone(),
        trusted_issuers: state.policy_registry.trusted_issuers().clone(),
        policies,
        overlap_index,
        ledger,
        witnesses,
        decisions,
        delivery_intents,
        delivery_attempts: state.delivery_attempts.clone(),
        request_bindings: state.request_bindings.clone(),
    }
}

/// Decodes and cryptographically re-verifies every component of a [`StatePayload`].
pub(crate) fn decode_state_payload(
    path: &Path,
    payload: StatePayload,
) -> Result<DecodedStoreState, StoreError> {
    let policy_registry = decode_policy_registry(
        path,
        payload.trusted_issuers,
        payload.policies,
        &payload.policy_registry_digest,
    )?;
    let overlap_index = OverlapIndex::from_spec(OverlapIndexSpec {
        generation: payload.overlap_index.generation,
        public_domains: payload.overlap_index.public_domains,
        audiences: payload.overlap_index.audiences,
        edges: payload.overlap_index.edges,
    })?;
    if overlap_index.index_digest() != payload.overlap_index.index_digest {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: "stored overlapIndex digest disagreed with recomputed digest".to_owned(),
        });
    }
    let ledger = decode_ledger(path, payload.ledger)?;
    let witness_store = decode_witnesses(path, payload.witnesses)?;
    let decisions = decode_decisions(path, payload.decisions)?;
    let delivery_intents = decode_delivery_intents(path, payload.delivery_intents)?;

    Ok(DecodedStoreState {
        store_id: payload.store_id,
        generation: payload.generation,
        publication_enabled: payload.publication_enabled,
        policy_generation: payload.policy_generation,
        policy_registry_digest: payload.policy_registry_digest,
        policy_registry,
        overlap_index,
        ledger,
        witness_store,
        decisions,
        delivery_intents,
        delivery_attempts: payload.delivery_attempts,
        request_bindings: payload.request_bindings,
    })
}

fn decode_policy_registry(
    path: &Path,
    trusted_issuers: BTreeSet<String>,
    policies: Vec<StoredPolicyEntry>,
    expected_digest: &str,
) -> Result<TrustedPolicyRegistry, StoreError> {
    let mut policy_registry = TrustedPolicyRegistry::new(trusted_issuers);
    for stored_pol in policies {
        let raw_bytes = canonicalize_value_jcs(&stored_pol.policy_json)?;
        let policy = parse_release_policy_bytes(&raw_bytes)?;
        if policy.policy_id() != stored_pol.policy_id
            || policy.revision() != stored_pol.revision
            || policy.policy_digest() != stored_pol.policy_digest
        {
            return Err(StoreError::CorruptedRecord {
                path: path.to_path_buf(),
                detail: format!(
                    "stored policy ({:?}, rev {}) disagreed with recomputed digest",
                    stored_pol.policy_id, stored_pol.revision
                ),
            });
        }
        if policy_registry.is_trusted_issuer(policy.issuer()) {
            policy_registry.upsert_policy(policy)?;
        } else {
            // Preserve previously registered policies whose issuer was later revoked so
            // live evaluation reports UntrustedIssuer rather than PolicyNotFound.
            let issuer = policy.issuer().to_owned();
            policy_registry.add_trusted_issuer(issuer.clone());
            policy_registry.upsert_policy(policy)?;
            policy_registry.revoke_issuer(&issuer);
        }
    }
    let recomputed_reg_digest = compute_policy_registry_digest(&policy_registry)?;
    if recomputed_reg_digest != expected_digest {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: "stored policyRegistryDigest disagreed with recomputed registry digest"
                .to_owned(),
        });
    }
    Ok(policy_registry)
}

fn decode_ledger(
    path: &Path,
    stored_ledger: StoredLedger,
) -> Result<ProtectedHistoryLedger, StoreError> {
    let mut ledger = ProtectedHistoryLedger::new();
    for dom in stored_ledger.expected_domains {
        ledger.register_expected_domain(dom)?;
    }
    if let Some(min_gen) = stored_ledger.min_expected_overlap_generation {
        ledger.set_min_expected_overlap_generation(min_gen)?;
    }
    for wm in stored_ledger.watermarks.into_values() {
        ledger.set_watermark(wm)?;
    }
    for (dom, stored_part) in stored_ledger.partitions {
        if dom != stored_part.domain_id {
            return Err(StoreError::CorruptedRecord {
                path: path.to_path_buf(),
                detail: format!(
                    "partition map key {dom:?} disagreed with domainId {:?}",
                    stored_part.domain_id
                ),
            });
        }
        let exposures: Vec<PriorExposureRecord> = stored_part
            .exposures
            .into_iter()
            .map(decode_exposure_record)
            .collect();
        let part = LedgerPartition::from_restored_state(
            stored_part.domain_id,
            exposures,
            stored_part.claimed_head_sequence,
            stored_part.claimed_head_digest,
            stored_part.restore_state,
        )?;
        ledger.insert_partition(part)?;
    }
    Ok(ledger)
}

fn decode_witnesses(
    path: &Path,
    stored_witnesses: BTreeMap<String, StoredWitness>,
) -> Result<ProtectedWitnessStore, StoreError> {
    let mut witness_store = ProtectedWitnessStore::new();
    for (exp_id, stored_wit) in stored_witnesses {
        let wit = decode_witness(path, &exp_id, stored_wit)?;
        witness_store.insert(wit)?;
    }
    Ok(witness_store)
}

fn decode_decisions(
    path: &Path,
    stored_decisions: BTreeMap<String, StoredDecisionEntry>,
) -> Result<BTreeMap<String, CommittedDecisionEntry>, StoreError> {
    let mut decisions = BTreeMap::new();
    for (dec_id, stored_dec) in stored_decisions {
        let entry = decode_decision_entry(path, &dec_id, stored_dec)?;
        decisions.insert(dec_id, entry);
    }
    Ok(decisions)
}

fn decode_delivery_intents(
    path: &Path,
    stored_intents: BTreeMap<String, StoredDeliveryIntent>,
) -> Result<BTreeMap<String, DeliveryIntentRecord>, StoreError> {
    let mut delivery_intents = BTreeMap::new();
    for (intent_id, stored_intent) in stored_intents {
        let intent = decode_delivery_intent(path, &intent_id, stored_intent)?;
        delivery_intents.insert(intent_id, intent);
    }
    Ok(delivery_intents)
}

fn encode_exposure_record(exp: &PriorExposureRecord) -> StoredExposureRecord {
    StoredExposureRecord {
        exposure_id: exp.exposure_id.clone(),
        domain_id: exp.domain_id.clone(),
        sequence: exp.sequence,
        decision_id: exp.decision_id.clone(),
        audience_id: exp.audience_id.clone(),
        policy_id: exp.policy_id.clone(),
        policy_revision: exp.policy_revision,
        mode: exp.mode,
        kind: exp.kind.clone(),
        artifact_name: exp.artifact_name.clone(),
        byte_digest: exp.byte_digest.clone(),
        witness: exp.witness.clone(),
        release_summary: exp.release_summary.clone(),
    }
}

fn decode_exposure_record(stored: StoredExposureRecord) -> PriorExposureRecord {
    PriorExposureRecord {
        exposure_id: stored.exposure_id,
        domain_id: stored.domain_id,
        sequence: stored.sequence,
        decision_id: stored.decision_id,
        audience_id: stored.audience_id,
        policy_id: stored.policy_id,
        policy_revision: stored.policy_revision,
        mode: stored.mode,
        kind: stored.kind,
        artifact_name: stored.artifact_name,
        byte_digest: stored.byte_digest,
        witness: stored.witness,
        release_summary: stored.release_summary,
    }
}

fn encode_unit_key(key: &ProtectedUnitKey) -> StoredUnitKey {
    let components = key
        .components()
        .iter()
        .map(|c| match c {
            UnitKeyValue::String(s) => StoredUnitKeyValue::String { value: s.clone() },
            UnitKeyValue::ExactInt(i) => StoredUnitKeyValue::ExactInt {
                value: i.to_string(),
            },
            UnitKeyValue::Bool(b) => StoredUnitKeyValue::Bool { value: *b },
        })
        .collect();
    StoredUnitKey {
        domain: key.domain().to_owned(),
        components,
    }
}

fn decode_unit_key(path: &Path, stored: StoredUnitKey) -> Result<ProtectedUnitKey, StoreError> {
    let mut comps = Vec::with_capacity(stored.components.len());
    for c in stored.components {
        match c {
            StoredUnitKeyValue::String { value } => comps.push(UnitKeyValue::String(value)),
            StoredUnitKeyValue::ExactInt { value } => {
                let parsed = value
                    .parse::<i128>()
                    .map_err(|e| StoreError::CorruptedRecord {
                        path: path.to_path_buf(),
                        detail: format!("invalid exact_int unit key {value:?}: {e}"),
                    })?;
                comps.push(UnitKeyValue::ExactInt(parsed));
            }
            StoredUnitKeyValue::Bool { value } => comps.push(UnitKeyValue::Bool(value)),
        }
    }
    Ok(ProtectedUnitKey::new(stored.domain, comps)?)
}

fn encode_checked_cell(cell: &CheckedCellContributions) -> StoredCheckedCell {
    let contributions = cell
        .unit_contributions()
        .iter()
        .map(|(unit, amount)| StoredUnitContribution {
            unit: encode_unit_key(unit),
            amount_minor_units: amount.to_string(),
        })
        .collect();
    StoredCheckedCell {
        cell_id: cell.cell_id().to_owned(),
        cut_digest: cell.cut_digest().to_owned(),
        measure_name: cell.measure_name().to_owned(),
        time_basis: cell.time_basis().to_owned(),
        unit_spec: cell.unit_spec().clone(),
        min_distinct_units: cell.min_distinct_units(),
        min_minor_units: cell.bounds().min_minor_units().to_string(),
        max_minor_units: cell.bounds().max_minor_units().to_string(),
        contributions,
        input_record_count: cell.input_record_count(),
        preaggregated_unit_count: cell.preaggregated_unit_count(),
        map_digest: cell.map_digest().to_owned(),
    }
}

fn decode_checked_cell(
    path: &Path,
    stored: StoredCheckedCell,
) -> Result<CheckedCellContributions, StoreError> {
    let min_b =
        stored
            .min_minor_units
            .parse::<i128>()
            .map_err(|e| StoreError::CorruptedRecord {
                path: path.to_path_buf(),
                detail: format!("invalid cell minMinorUnits: {e}"),
            })?;
    let max_b =
        stored
            .max_minor_units
            .parse::<i128>()
            .map_err(|e| StoreError::CorruptedRecord {
                path: path.to_path_buf(),
                detail: format!("invalid cell maxMinorUnits: {e}"),
            })?;
    let bounds = ExactContributionBounds::new(min_b, max_b)?;
    let mut contributions = BTreeMap::new();
    for entry in stored.contributions {
        let key = decode_unit_key(path, entry.unit)?;
        let amt =
            entry
                .amount_minor_units
                .parse::<i128>()
                .map_err(|e| StoreError::CorruptedRecord {
                    path: path.to_path_buf(),
                    detail: format!("invalid unit contribution amount: {e}"),
                })?;
        if contributions.insert(key, amt).is_some() {
            return Err(StoreError::CorruptedRecord {
                path: path.to_path_buf(),
                detail: "duplicate unit key inside stored CheckedCellContributions".to_owned(),
            });
        }
    }
    Ok(CheckedCellContributions::reconstruct_verified(
        stored.cell_id,
        stored.cut_digest,
        stored.measure_name,
        stored.time_basis,
        &stored.unit_spec,
        stored.min_distinct_units,
        bounds,
        contributions,
        stored.input_record_count,
        stored.preaggregated_unit_count,
        &stored.map_digest,
    )?)
}

fn encode_known_unit(ku: &KnownUnitDisclosure) -> StoredKnownUnit {
    StoredKnownUnit {
        unit: encode_unit_key(&ku.unit),
        known_contribution_minor_units: ku.known_contribution_minor_units.map(|v| v.to_string()),
    }
}

fn decode_known_unit(
    path: &Path,
    stored: StoredKnownUnit,
) -> Result<KnownUnitDisclosure, StoreError> {
    let unit = decode_unit_key(path, stored.unit)?;
    let val = match stored.known_contribution_minor_units {
        Some(s) => Some(s.parse::<i128>().map_err(|e| StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!("invalid known_contribution_minor_units: {e}"),
        })?),
        None => None,
    };
    Ok(KnownUnitDisclosure {
        unit,
        known_contribution_minor_units: val,
    })
}

fn encode_exposure_modeling(modeling: &PriorExposureModeling) -> StoredExposureModeling {
    match modeling {
        PriorExposureModeling::RestrictedCells { cells, known_units } => {
            StoredExposureModeling::RestrictedCells {
                cells: cells.iter().map(encode_checked_cell).collect(),
                known_units: known_units.iter().map(encode_known_unit).collect(),
            }
        }
        PriorExposureModeling::DisclosedKnownUnits {
            known_units,
            auxiliary_cells,
        } => StoredExposureModeling::DisclosedKnownUnits {
            known_units: known_units.iter().map(encode_known_unit).collect(),
            auxiliary_cells: auxiliary_cells.iter().map(encode_checked_cell).collect(),
        },
        PriorExposureModeling::UnrelatedToMeasure {
            attestation_id,
            attested_by,
            measure_name,
            unit_spec,
            time_basis,
            cut_digest,
        } => StoredExposureModeling::UnrelatedToMeasure {
            attestation_id: attestation_id.clone(),
            attested_by: attested_by.clone(),
            measure_name: measure_name.clone(),
            unit_spec: unit_spec.clone(),
            time_basis: time_basis.clone(),
            cut_digest: cut_digest.clone(),
        },
    }
}

fn encode_witness(wit: &PriorExposureWitness) -> StoredWitness {
    let modeling = encode_exposure_modeling(wit.modeling());
    StoredWitness {
        witness_id: wit.witness_id().to_owned(),
        exposure_id: wit.exposure_id().to_owned(),
        witness_digest: wit.witness_digest().to_owned(),
        modeling,
    }
}

fn decode_witness(
    path: &Path,
    expected_exposure_id: &str,
    stored: StoredWitness,
) -> Result<PriorExposureWitness, StoreError> {
    if stored.exposure_id != expected_exposure_id {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "witness map key {expected_exposure_id:?} disagreed with exposureId {:?}",
                stored.exposure_id
            ),
        });
    }
    let modeling = match stored.modeling {
        StoredExposureModeling::RestrictedCells { cells, known_units } => {
            let mut decoded_cells = Vec::with_capacity(cells.len());
            for c in cells {
                decoded_cells.push(decode_checked_cell(path, c)?);
            }
            let mut decoded_known = Vec::with_capacity(known_units.len());
            for k in known_units {
                decoded_known.push(decode_known_unit(path, k)?);
            }
            PriorExposureModeling::RestrictedCells {
                cells: decoded_cells,
                known_units: decoded_known,
            }
        }
        StoredExposureModeling::DisclosedKnownUnits {
            known_units,
            auxiliary_cells,
        } => {
            let mut decoded_known = Vec::with_capacity(known_units.len());
            for k in known_units {
                decoded_known.push(decode_known_unit(path, k)?);
            }
            let mut decoded_cells = Vec::with_capacity(auxiliary_cells.len());
            for c in auxiliary_cells {
                decoded_cells.push(decode_checked_cell(path, c)?);
            }
            PriorExposureModeling::DisclosedKnownUnits {
                known_units: decoded_known,
                auxiliary_cells: decoded_cells,
            }
        }
        StoredExposureModeling::UnrelatedToMeasure {
            attestation_id,
            attested_by,
            measure_name,
            unit_spec,
            time_basis,
            cut_digest,
        } => PriorExposureModeling::UnrelatedToMeasure {
            attestation_id,
            attested_by,
            measure_name,
            unit_spec,
            time_basis,
            cut_digest,
        },
    };
    let wit = PriorExposureWitness::new(stored.witness_id, stored.exposure_id, modeling)?;
    if wit.witness_digest() != stored.witness_digest {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "recomputed witness digest {} disagreed with stored digest {}",
                wit.witness_digest(),
                stored.witness_digest
            ),
        });
    }
    Ok(wit)
}

fn encode_decision_entry(entry: &CommittedDecisionEntry) -> StoredDecisionEntry {
    let d = &entry.decision;
    let deny_reasons = d
        .deny_reasons()
        .iter()
        .map(StoredDecisionReason::from_reason)
        .collect();
    let review_reasons = d
        .review_reasons()
        .iter()
        .map(StoredDecisionReason::from_reason)
        .collect();
    StoredDecisionEntry {
        decision_digest: d.decision_digest().to_owned(),
        decision_subject_digest: d.decision_subject_digest().map(ToOwned::to_owned),
        phase: d.phase(),
        verdict: d.verdict(),
        request_id: d.request_id().to_owned(),
        principal: d.principal().to_owned(),
        destination: d.destination().to_owned(),
        audience: d.audience().to_owned(),
        purpose: d.purpose().to_owned(),
        release_mode: d.release_mode(),
        policy_id: d.policy_id().to_owned(),
        policy_revision: d.policy_revision(),
        policy_digest: d.policy_digest().map(ToOwned::to_owned),
        authorization_snapshot: d.authorization_snapshot().cloned(),
        source_identities: d.source_identities().cloned(),
        projected_identities: d.projected_identities().cloned(),
        coverage_outcome: d.coverage_outcome().cloned(),
        disclosure_inventory_digest: d.disclosure_inventory_digest().map(ToOwned::to_owned),
        staged_subject: d.staged_subject().cloned(),
        overlap_index_generation: d.overlap_index_generation(),
        overlap_index_digest: d.overlap_index_digest().map(ToOwned::to_owned),
        history_snapshot_digest: d.history_snapshot_digest().map(ToOwned::to_owned),
        ordered_domain_heads_read: d
            .ordered_domain_heads_read()
            .map(<[DomainHeadBinding]>::to_vec),
        residual_partition_digest: d.residual_partition_digest().map(ToOwned::to_owned),
        deny_reasons,
        review_reasons,
        committed_generation: entry.committed_generation,
        recorded_at_epoch_secs: entry.recorded_at_epoch_secs,
        exposure_ids: entry.exposure_ids.clone(),
        delivery_intent_id: entry.delivery_intent_id.clone(),
    }
}

fn decode_decision_entry(
    path: &Path,
    expected_key: &str,
    stored: StoredDecisionEntry,
) -> Result<CommittedDecisionEntry, StoreError> {
    if stored.decision_digest != expected_key {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "decision map key {expected_key:?} disagreed with decisionDigest {:?}",
                stored.decision_digest
            ),
        });
    }
    let mut deny_reasons = Vec::with_capacity(stored.deny_reasons.len());
    for r in stored.deny_reasons {
        deny_reasons.push(r.into_reason(path)?);
    }
    let mut review_reasons = Vec::with_capacity(stored.review_reasons.len());
    for r in stored.review_reasons {
        review_reasons.push(r.into_reason(path)?);
    }
    let parts = ReleaseDecisionParts {
        phase: stored.phase,
        verdict: stored.verdict,
        request_id: stored.request_id,
        principal: stored.principal,
        destination: stored.destination,
        audience: stored.audience,
        purpose: stored.purpose,
        release_mode: stored.release_mode,
        policy_id: stored.policy_id,
        policy_revision: stored.policy_revision,
        policy_digest: stored.policy_digest,
        authorization_snapshot: stored.authorization_snapshot,
        source_identities: stored.source_identities,
        projected_identities: stored.projected_identities,
        coverage_outcome: stored.coverage_outcome,
        disclosure_inventory_digest: stored.disclosure_inventory_digest,
        staged_subject: stored.staged_subject,
        overlap_index_generation: stored.overlap_index_generation,
        overlap_index_digest: stored.overlap_index_digest,
        history_snapshot_digest: stored.history_snapshot_digest,
        ordered_domain_heads_read: stored.ordered_domain_heads_read,
        residual_partition_digest: stored.residual_partition_digest,
        deny_reasons,
        review_reasons,
    };
    let decision = ReleaseDecision::reconstruct_verified(
        parts,
        &stored.decision_digest,
        stored.decision_subject_digest.as_deref(),
    )?;
    Ok(CommittedDecisionEntry {
        decision,
        committed_generation: stored.committed_generation,
        recorded_at_epoch_secs: stored.recorded_at_epoch_secs,
        exposure_ids: stored.exposure_ids,
        delivery_intent_id: stored.delivery_intent_id,
    })
}

/// Owned mirror of [`HistoryResolutionReason`] for lossless storage serde without `&'static str`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum OwnedHistoryResolutionReason {
    UnknownAudience {
        audience_id: String,
    },
    InsufficientSeparationEvidence {
        audience_id: String,
        namespace: String,
    },
    AmbiguousAudienceOverlap {
        audience_id: String,
        detail: String,
    },
    AmbiguousOverlapEdge {
        audience_a: String,
        audience_b: String,
        detail: String,
    },
    UnindexedExposureAudience {
        domain_id: String,
        audience_id: String,
    },
    MissingLedgerPartition {
        domain_id: String,
    },
    IncompleteRestore {
        domain_id: String,
        expected_sequence: u64,
        restored_sequence: u64,
    },
    HistoryUnavailable {
        domain_id: String,
        detail: String,
    },
    UnexplainedHistoryDrop {
        domain_id: String,
        expected_min_sequence: u64,
        observed_sequence: u64,
    },
    WatermarkHistoryDivergence {
        domain_id: String,
        watermark_sequence: u64,
    },
    ExposureSequenceGap {
        domain_id: String,
        expected_sequence: u64,
        observed_sequence: u64,
    },
    CorruptedDomainHead {
        domain_id: String,
    },
    MissingExposureWitness {
        domain_id: String,
        exposure_id: String,
    },
    UnverifiedExternalImport {
        domain_id: String,
        exposure_id: String,
    },
    OverlapGenerationRegression {
        expected_min_generation: u64,
        observed_generation: u64,
    },
    AnalysisBudgetExhausted {
        limit: String,
        observed: u64,
        max: u64,
    },
}

impl OwnedHistoryResolutionReason {
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive 1-to-1 enum mirror conversion across all HistoryResolutionReason variants"
    )]
    fn from_reason(reason: &HistoryResolutionReason) -> Self {
        match reason {
            HistoryResolutionReason::UnknownAudience { audience_id } => Self::UnknownAudience {
                audience_id: audience_id.clone(),
            },
            HistoryResolutionReason::InsufficientSeparationEvidence {
                audience_id,
                namespace,
            } => Self::InsufficientSeparationEvidence {
                audience_id: audience_id.clone(),
                namespace: namespace.clone(),
            },
            HistoryResolutionReason::AmbiguousAudienceOverlap {
                audience_id,
                detail,
            } => Self::AmbiguousAudienceOverlap {
                audience_id: audience_id.clone(),
                detail: detail.clone(),
            },
            HistoryResolutionReason::AmbiguousOverlapEdge {
                audience_a,
                audience_b,
                detail,
            } => Self::AmbiguousOverlapEdge {
                audience_a: audience_a.clone(),
                audience_b: audience_b.clone(),
                detail: detail.clone(),
            },
            HistoryResolutionReason::UnindexedExposureAudience {
                domain_id,
                audience_id,
            } => Self::UnindexedExposureAudience {
                domain_id: domain_id.clone(),
                audience_id: audience_id.clone(),
            },
            HistoryResolutionReason::MissingLedgerPartition { domain_id } => {
                Self::MissingLedgerPartition {
                    domain_id: domain_id.clone(),
                }
            }
            HistoryResolutionReason::IncompleteRestore {
                domain_id,
                expected_sequence,
                restored_sequence,
            } => Self::IncompleteRestore {
                domain_id: domain_id.clone(),
                expected_sequence: *expected_sequence,
                restored_sequence: *restored_sequence,
            },
            HistoryResolutionReason::HistoryUnavailable { domain_id, detail } => {
                Self::HistoryUnavailable {
                    domain_id: domain_id.clone(),
                    detail: detail.clone(),
                }
            }
            HistoryResolutionReason::UnexplainedHistoryDrop {
                domain_id,
                expected_min_sequence,
                observed_sequence,
            } => Self::UnexplainedHistoryDrop {
                domain_id: domain_id.clone(),
                expected_min_sequence: *expected_min_sequence,
                observed_sequence: *observed_sequence,
            },
            HistoryResolutionReason::WatermarkHistoryDivergence {
                domain_id,
                watermark_sequence,
            } => Self::WatermarkHistoryDivergence {
                domain_id: domain_id.clone(),
                watermark_sequence: *watermark_sequence,
            },
            HistoryResolutionReason::ExposureSequenceGap {
                domain_id,
                expected_sequence,
                observed_sequence,
            } => Self::ExposureSequenceGap {
                domain_id: domain_id.clone(),
                expected_sequence: *expected_sequence,
                observed_sequence: *observed_sequence,
            },
            HistoryResolutionReason::CorruptedDomainHead { domain_id } => {
                Self::CorruptedDomainHead {
                    domain_id: domain_id.clone(),
                }
            }
            HistoryResolutionReason::MissingExposureWitness {
                domain_id,
                exposure_id,
            } => Self::MissingExposureWitness {
                domain_id: domain_id.clone(),
                exposure_id: exposure_id.clone(),
            },
            HistoryResolutionReason::UnverifiedExternalImport {
                domain_id,
                exposure_id,
            } => Self::UnverifiedExternalImport {
                domain_id: domain_id.clone(),
                exposure_id: exposure_id.clone(),
            },
            HistoryResolutionReason::OverlapGenerationRegression {
                expected_min_generation,
                observed_generation,
            } => Self::OverlapGenerationRegression {
                expected_min_generation: *expected_min_generation,
                observed_generation: *observed_generation,
            },
            HistoryResolutionReason::AnalysisBudgetExhausted {
                limit,
                observed,
                max,
            } => Self::AnalysisBudgetExhausted {
                limit: (*limit).to_owned(),
                observed: *observed,
                max: *max,
            },
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive 1-to-1 enum mirror conversion across all HistoryResolutionReason variants"
    )]
    fn into_reason(self, path: &Path) -> Result<HistoryResolutionReason, StoreError> {
        Ok(match self {
            Self::UnknownAudience { audience_id } => {
                HistoryResolutionReason::UnknownAudience { audience_id }
            }
            Self::InsufficientSeparationEvidence {
                audience_id,
                namespace,
            } => HistoryResolutionReason::InsufficientSeparationEvidence {
                audience_id,
                namespace,
            },
            Self::AmbiguousAudienceOverlap {
                audience_id,
                detail,
            } => HistoryResolutionReason::AmbiguousAudienceOverlap {
                audience_id,
                detail,
            },
            Self::AmbiguousOverlapEdge {
                audience_a,
                audience_b,
                detail,
            } => HistoryResolutionReason::AmbiguousOverlapEdge {
                audience_a,
                audience_b,
                detail,
            },
            Self::UnindexedExposureAudience {
                domain_id,
                audience_id,
            } => HistoryResolutionReason::UnindexedExposureAudience {
                domain_id,
                audience_id,
            },
            Self::MissingLedgerPartition { domain_id } => {
                HistoryResolutionReason::MissingLedgerPartition { domain_id }
            }
            Self::IncompleteRestore {
                domain_id,
                expected_sequence,
                restored_sequence,
            } => HistoryResolutionReason::IncompleteRestore {
                domain_id,
                expected_sequence,
                restored_sequence,
            },
            Self::HistoryUnavailable { domain_id, detail } => {
                HistoryResolutionReason::HistoryUnavailable { domain_id, detail }
            }
            Self::UnexplainedHistoryDrop {
                domain_id,
                expected_min_sequence,
                observed_sequence,
            } => HistoryResolutionReason::UnexplainedHistoryDrop {
                domain_id,
                expected_min_sequence,
                observed_sequence,
            },
            Self::WatermarkHistoryDivergence {
                domain_id,
                watermark_sequence,
            } => HistoryResolutionReason::WatermarkHistoryDivergence {
                domain_id,
                watermark_sequence,
            },
            Self::ExposureSequenceGap {
                domain_id,
                expected_sequence,
                observed_sequence,
            } => HistoryResolutionReason::ExposureSequenceGap {
                domain_id,
                expected_sequence,
                observed_sequence,
            },
            Self::CorruptedDomainHead { domain_id } => {
                HistoryResolutionReason::CorruptedDomainHead { domain_id }
            }
            Self::MissingExposureWitness {
                domain_id,
                exposure_id,
            } => HistoryResolutionReason::MissingExposureWitness {
                domain_id,
                exposure_id,
            },
            Self::UnverifiedExternalImport {
                domain_id,
                exposure_id,
            } => HistoryResolutionReason::UnverifiedExternalImport {
                domain_id,
                exposure_id,
            },
            Self::OverlapGenerationRegression {
                expected_min_generation,
                observed_generation,
            } => HistoryResolutionReason::OverlapGenerationRegression {
                expected_min_generation,
                observed_generation,
            },
            Self::AnalysisBudgetExhausted {
                limit,
                observed,
                max,
            } => {
                let static_limit: &'static str = match limit.as_str() {
                    "maxWorkSteps" => "maxWorkSteps",
                    "maxCells" => "maxCells",
                    "maxBytes" => "maxBytes",
                    other => {
                        return Err(StoreError::CorruptedRecord {
                            path: path.to_path_buf(),
                            detail: format!("unknown history budget limit {other:?}"),
                        });
                    }
                };
                HistoryResolutionReason::AnalysisBudgetExhausted {
                    limit: static_limit,
                    observed,
                    max,
                }
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum OwnedStagingBlockReason {
    DisclosureBlocked {
        verdict: ReleaseVerdict,
    },
    PolicyBindingMismatch {
        detail: String,
    },
    ProjectionBindingMismatch {
        detail: String,
    },
    UnapprovedTemplateOrShape {
        detail: String,
    },
    ChangedOrUnapprovedReader {
        detail: String,
    },
    DisallowedBundleRole {
        role: String,
        path: String,
    },
    UnusedBlob {
        location: String,
        detail: String,
    },
    TrailingContent {
        location: String,
        extra_bytes: usize,
    },
    DisallowedExternalEntry {
        path: String,
    },
    DisallowedNestedCarrier {
        path: String,
    },
    HiddenAlternateRepresentation {
        location: String,
        detail: String,
    },
    MalformedStagedCarrier {
        detail: String,
    },
    DeterministicRebuildMismatch {
        expected_len: usize,
        actual_len: usize,
        first_diff_offset: Option<usize>,
    },
    ProtectedMarkerDetected {
        surface: SurfaceCategory,
        location: String,
        violation: SurfaceViolationKind,
    },
    NestingDepthExceeded {
        limit_kind: String,
        limit: usize,
        actual: usize,
    },
    DecodedSizeLimitExceeded {
        limit_kind: String,
        limit: usize,
        actual: usize,
    },
    WorkBudgetExhausted {
        limit_kind: String,
        limit: u64,
        actual: u64,
    },
}

impl OwnedStagingBlockReason {
    fn from_reason(reason: &StagingBlockReason) -> Self {
        match reason {
            StagingBlockReason::DisclosureBlocked { verdict } => {
                Self::DisclosureBlocked { verdict: *verdict }
            }
            StagingBlockReason::PolicyBindingMismatch { detail } => Self::PolicyBindingMismatch {
                detail: detail.clone(),
            },
            StagingBlockReason::ProjectionBindingMismatch { detail } => {
                Self::ProjectionBindingMismatch {
                    detail: detail.clone(),
                }
            }
            StagingBlockReason::UnapprovedTemplateOrShape { detail } => {
                Self::UnapprovedTemplateOrShape {
                    detail: detail.clone(),
                }
            }
            StagingBlockReason::ChangedOrUnapprovedReader { detail } => {
                Self::ChangedOrUnapprovedReader {
                    detail: detail.clone(),
                }
            }
            StagingBlockReason::DisallowedBundleRole { role, path } => Self::DisallowedBundleRole {
                role: role.clone(),
                path: path.clone(),
            },
            StagingBlockReason::UnusedBlob { location, detail } => Self::UnusedBlob {
                location: location.clone(),
                detail: detail.clone(),
            },
            StagingBlockReason::TrailingContent {
                location,
                extra_bytes,
            } => Self::TrailingContent {
                location: location.clone(),
                extra_bytes: *extra_bytes,
            },
            StagingBlockReason::DisallowedExternalEntry { path } => {
                Self::DisallowedExternalEntry { path: path.clone() }
            }
            StagingBlockReason::DisallowedNestedCarrier { path } => {
                Self::DisallowedNestedCarrier { path: path.clone() }
            }
            StagingBlockReason::HiddenAlternateRepresentation { location, detail } => {
                Self::HiddenAlternateRepresentation {
                    location: location.clone(),
                    detail: detail.clone(),
                }
            }
            StagingBlockReason::MalformedStagedCarrier { detail } => Self::MalformedStagedCarrier {
                detail: detail.clone(),
            },
            StagingBlockReason::DeterministicRebuildMismatch {
                expected_len,
                actual_len,
                first_diff_offset,
            } => Self::DeterministicRebuildMismatch {
                expected_len: *expected_len,
                actual_len: *actual_len,
                first_diff_offset: *first_diff_offset,
            },
            StagingBlockReason::ProtectedMarkerDetected {
                surface,
                location,
                violation,
            } => Self::ProtectedMarkerDetected {
                surface: *surface,
                location: location.clone(),
                violation: *violation,
            },
            StagingBlockReason::NestingDepthExceeded {
                limit_kind,
                limit,
                actual,
            } => Self::NestingDepthExceeded {
                limit_kind: (*limit_kind).to_owned(),
                limit: *limit,
                actual: *actual,
            },
            StagingBlockReason::DecodedSizeLimitExceeded {
                limit_kind,
                limit,
                actual,
            } => Self::DecodedSizeLimitExceeded {
                limit_kind: (*limit_kind).to_owned(),
                limit: *limit,
                actual: *actual,
            },
            StagingBlockReason::WorkBudgetExhausted {
                limit_kind,
                limit,
                actual,
            } => Self::WorkBudgetExhausted {
                limit_kind: (*limit_kind).to_owned(),
                limit: *limit,
                actual: *actual,
            },
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive 1-to-1 enum mirror conversion across all StagingBlockReason variants"
    )]
    fn into_reason(self, path: &Path) -> Result<StagingBlockReason, StoreError> {
        Ok(match self {
            Self::DisclosureBlocked { verdict } => {
                StagingBlockReason::DisclosureBlocked { verdict }
            }
            Self::PolicyBindingMismatch { detail } => {
                StagingBlockReason::PolicyBindingMismatch { detail }
            }
            Self::ProjectionBindingMismatch { detail } => {
                StagingBlockReason::ProjectionBindingMismatch { detail }
            }
            Self::UnapprovedTemplateOrShape { detail } => {
                StagingBlockReason::UnapprovedTemplateOrShape { detail }
            }
            Self::ChangedOrUnapprovedReader { detail } => {
                StagingBlockReason::ChangedOrUnapprovedReader { detail }
            }
            Self::DisallowedBundleRole { role, path: p } => {
                StagingBlockReason::DisallowedBundleRole { role, path: p }
            }
            Self::UnusedBlob { location, detail } => {
                StagingBlockReason::UnusedBlob { location, detail }
            }
            Self::TrailingContent {
                location,
                extra_bytes,
            } => StagingBlockReason::TrailingContent {
                location,
                extra_bytes,
            },
            Self::DisallowedExternalEntry { path: p } => {
                StagingBlockReason::DisallowedExternalEntry { path: p }
            }
            Self::DisallowedNestedCarrier { path: p } => {
                StagingBlockReason::DisallowedNestedCarrier { path: p }
            }
            Self::HiddenAlternateRepresentation { location, detail } => {
                StagingBlockReason::HiddenAlternateRepresentation { location, detail }
            }
            Self::MalformedStagedCarrier { detail } => {
                StagingBlockReason::MalformedStagedCarrier { detail }
            }
            Self::DeterministicRebuildMismatch {
                expected_len,
                actual_len,
                first_diff_offset,
            } => StagingBlockReason::DeterministicRebuildMismatch {
                expected_len,
                actual_len,
                first_diff_offset,
            },
            Self::ProtectedMarkerDetected {
                surface,
                location,
                violation,
            } => StagingBlockReason::ProtectedMarkerDetected {
                surface,
                location,
                violation,
            },
            Self::NestingDepthExceeded {
                limit_kind,
                limit,
                actual,
            } => {
                let kind: &'static str = match limit_kind.as_str() {
                    "carrier_nesting_depth" => "carrier_nesting_depth",
                    "json_depth" => "json_depth",
                    other => {
                        return Err(StoreError::CorruptedRecord {
                            path: path.to_path_buf(),
                            detail: format!("unknown staging nesting limit_kind {other:?}"),
                        });
                    }
                };
                StagingBlockReason::NestingDepthExceeded {
                    limit_kind: kind,
                    limit,
                    actual,
                }
            }
            Self::DecodedSizeLimitExceeded {
                limit_kind,
                limit,
                actual,
            } => {
                let kind: &'static str = match limit_kind.as_str() {
                    "staged_bytes" => "staged_bytes",
                    "total_decoded_bytes" => "total_decoded_bytes",
                    "encoded_payload_bytes" => "encoded_payload_bytes",
                    "wasm_bytes" => "wasm_bytes",
                    "carrier_bytes" => "carrier_bytes",
                    "entries" => "entries",
                    "entry_bytes" => "entry_bytes",
                    "manifest_bytes" => "manifest_bytes",
                    "parent_depth" => "parent_depth",
                    "path_bytes" => "path_bytes",
                    "total_bytes" => "total_bytes",
                    "decoded_payload_bytes" => "decoded_payload_bytes",
                    "html_document_bytes" => "html_document_bytes",
                    "html_tag_attributes" => "html_tag_attributes",
                    "html_tag_bytes" => "html_tag_bytes",
                    other => {
                        return Err(StoreError::CorruptedRecord {
                            path: path.to_path_buf(),
                            detail: format!("unknown staging size limit_kind {other:?}"),
                        });
                    }
                };
                StagingBlockReason::DecodedSizeLimitExceeded {
                    limit_kind: kind,
                    limit,
                    actual,
                }
            }
            Self::WorkBudgetExhausted {
                limit_kind,
                limit,
                actual,
            } => {
                let kind: &'static str = match limit_kind.as_str() {
                    "work_steps" => "work_steps",
                    "inventory_regions" => "inventory_regions",
                    other => {
                        return Err(StoreError::CorruptedRecord {
                            path: path.to_path_buf(),
                            detail: format!("unknown staging work limit_kind {other:?}"),
                        });
                    }
                };
                StagingBlockReason::WorkBudgetExhausted {
                    limit_kind: kind,
                    limit,
                    actual,
                }
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "group",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum StoredDecisionReason {
    Authority(AuthReason),
    Disclosure(DisclosureReason),
    History(OwnedHistoryResolutionReason),
    Staging(OwnedStagingBlockReason),
    CoverageNotEstablished {
        state: QueryAccessState,
    },
    HistoryQueryBindingMismatch {
        detail: String,
    },
    StagedCandidateBindingMismatch {
        detail: String,
    },
    StagedBytesDigestMismatch {
        expected_sha256: String,
        actual_sha256: String,
    },
    StagingNotCompleted,
    CrossPolicyComparisonNotAuthorized {
        candidate_policy_id: String,
        compared_policy_id: String,
    },
    RestrictedCompositionMissing,
    MissingExposureWitness {
        exposure_id: String,
    },
    ExposureWitnessMismatch {
        exposure_id: String,
        detail: String,
    },
    RestoredWinnerChangedValueBasis {
        component_id: String,
        detail: String,
    },
    CrossCutComparisonRequiresReview {
        component_id: String,
        cut_digest: String,
        reference_cut_digest: String,
    },
    CandidateCellResolutionBlocked {
        component_id: String,
        cell_id: String,
        verdict: ReleaseVerdict,
        detail: String,
    },
    ResidualPolicyMismatch {
        detail: String,
    },
    ResidualClassUndersizedCell {
        cell_id: String,
        residual_unit_count: usize,
        min_required_units: u64,
    },
    ResidualClassBelowMinimum {
        cell_ids: Vec<String>,
        observed_units: usize,
        min_required_units: u64,
    },
    ResidualClassAtLowerBound {
        cell_ids: Vec<String>,
        unit_count: usize,
        class_total_minor_units: String,
        lower_bound_minor_units: String,
    },
    ResidualClassAtUpperBound {
        cell_ids: Vec<String>,
        unit_count: usize,
        class_total_minor_units: String,
        upper_bound_minor_units: String,
    },
    ResidualContributionOutOfRange {
        min_minor_units: String,
        max_minor_units: String,
        violating_unit_count: usize,
    },
    ResidualIncompatibleBasis {
        cell_id: String,
        field: String,
    },
    ResidualHeterogeneousBounds {
        cell_id: String,
    },
    ResidualInconsistentUnitContribution {
        cell_id: String,
        conflicting_unit_count: usize,
    },
    ResidualWorkBudgetExceeded {
        limit: String,
        observed: u64,
        max: u64,
    },
    ResidualArithmeticOverflow {
        context: String,
    },
}

impl StoredDecisionReason {
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive 1-to-1 enum mirror conversion across all DecisionReason variants"
    )]
    fn from_reason(reason: &DecisionReason) -> Self {
        match reason {
            DecisionReason::Authority(r) => Self::Authority(r.clone()),
            DecisionReason::Disclosure(r) => Self::Disclosure(r.clone()),
            DecisionReason::History(r) => {
                Self::History(OwnedHistoryResolutionReason::from_reason(r))
            }
            DecisionReason::Staging(r) => Self::Staging(OwnedStagingBlockReason::from_reason(r)),
            DecisionReason::CoverageNotEstablished { state } => {
                Self::CoverageNotEstablished { state: *state }
            }
            DecisionReason::HistoryQueryBindingMismatch { detail } => {
                Self::HistoryQueryBindingMismatch {
                    detail: detail.clone(),
                }
            }
            DecisionReason::StagedCandidateBindingMismatch { detail } => {
                Self::StagedCandidateBindingMismatch {
                    detail: detail.clone(),
                }
            }
            DecisionReason::StagedBytesDigestMismatch {
                expected_sha256,
                actual_sha256,
            } => Self::StagedBytesDigestMismatch {
                expected_sha256: expected_sha256.clone(),
                actual_sha256: actual_sha256.clone(),
            },
            DecisionReason::StagingNotCompleted => Self::StagingNotCompleted,
            DecisionReason::CrossPolicyComparisonNotAuthorized {
                candidate_policy_id,
                compared_policy_id,
            } => Self::CrossPolicyComparisonNotAuthorized {
                candidate_policy_id: candidate_policy_id.clone(),
                compared_policy_id: compared_policy_id.clone(),
            },
            DecisionReason::RestrictedCompositionMissing => Self::RestrictedCompositionMissing,
            DecisionReason::MissingExposureWitness { exposure_id } => {
                Self::MissingExposureWitness {
                    exposure_id: exposure_id.clone(),
                }
            }
            DecisionReason::ExposureWitnessMismatch {
                exposure_id,
                detail,
            } => Self::ExposureWitnessMismatch {
                exposure_id: exposure_id.clone(),
                detail: detail.clone(),
            },
            DecisionReason::RestoredWinnerChangedValueBasis {
                component_id,
                detail,
            } => Self::RestoredWinnerChangedValueBasis {
                component_id: component_id.clone(),
                detail: detail.clone(),
            },
            DecisionReason::CrossCutComparisonRequiresReview {
                component_id,
                cut_digest,
                reference_cut_digest,
            } => Self::CrossCutComparisonRequiresReview {
                component_id: component_id.clone(),
                cut_digest: cut_digest.clone(),
                reference_cut_digest: reference_cut_digest.clone(),
            },
            DecisionReason::CandidateCellResolutionBlocked {
                component_id,
                cell_id,
                verdict,
                detail,
            } => Self::CandidateCellResolutionBlocked {
                component_id: component_id.clone(),
                cell_id: cell_id.clone(),
                verdict: *verdict,
                detail: detail.clone(),
            },
            DecisionReason::ResidualPolicyMismatch { detail } => Self::ResidualPolicyMismatch {
                detail: detail.clone(),
            },
            DecisionReason::ResidualClassUndersizedCell {
                cell_id,
                residual_unit_count,
                min_required_units,
            } => Self::ResidualClassUndersizedCell {
                cell_id: cell_id.clone(),
                residual_unit_count: *residual_unit_count,
                min_required_units: *min_required_units,
            },
            DecisionReason::ResidualClassBelowMinimum {
                cell_ids,
                observed_units,
                min_required_units,
            } => Self::ResidualClassBelowMinimum {
                cell_ids: cell_ids.clone(),
                observed_units: *observed_units,
                min_required_units: *min_required_units,
            },
            DecisionReason::ResidualClassAtLowerBound {
                cell_ids,
                unit_count,
                class_total_minor_units,
                lower_bound_minor_units,
            } => Self::ResidualClassAtLowerBound {
                cell_ids: cell_ids.clone(),
                unit_count: *unit_count,
                class_total_minor_units: class_total_minor_units.clone(),
                lower_bound_minor_units: lower_bound_minor_units.clone(),
            },
            DecisionReason::ResidualClassAtUpperBound {
                cell_ids,
                unit_count,
                class_total_minor_units,
                upper_bound_minor_units,
            } => Self::ResidualClassAtUpperBound {
                cell_ids: cell_ids.clone(),
                unit_count: *unit_count,
                class_total_minor_units: class_total_minor_units.clone(),
                upper_bound_minor_units: upper_bound_minor_units.clone(),
            },
            DecisionReason::ResidualContributionOutOfRange {
                min_minor_units,
                max_minor_units,
                violating_unit_count,
            } => Self::ResidualContributionOutOfRange {
                min_minor_units: min_minor_units.clone(),
                max_minor_units: max_minor_units.clone(),
                violating_unit_count: *violating_unit_count,
            },
            DecisionReason::ResidualIncompatibleBasis { cell_id, field } => {
                Self::ResidualIncompatibleBasis {
                    cell_id: cell_id.clone(),
                    field: field.clone(),
                }
            }
            DecisionReason::ResidualHeterogeneousBounds { cell_id } => {
                Self::ResidualHeterogeneousBounds {
                    cell_id: cell_id.clone(),
                }
            }
            DecisionReason::ResidualInconsistentUnitContribution {
                cell_id,
                conflicting_unit_count,
            } => Self::ResidualInconsistentUnitContribution {
                cell_id: cell_id.clone(),
                conflicting_unit_count: *conflicting_unit_count,
            },
            DecisionReason::ResidualWorkBudgetExceeded {
                limit,
                observed,
                max,
            } => Self::ResidualWorkBudgetExceeded {
                limit: limit.clone(),
                observed: *observed,
                max: *max,
            },
            DecisionReason::ResidualArithmeticOverflow { context } => {
                Self::ResidualArithmeticOverflow {
                    context: context.clone(),
                }
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive 1-to-1 enum mirror conversion across all DecisionReason variants"
    )]
    fn into_reason(self, path: &Path) -> Result<DecisionReason, StoreError> {
        Ok(match self {
            Self::Authority(r) => DecisionReason::Authority(r),
            Self::Disclosure(r) => DecisionReason::Disclosure(r),
            Self::History(r) => DecisionReason::History(r.into_reason(path)?),
            Self::Staging(r) => DecisionReason::Staging(r.into_reason(path)?),
            Self::CoverageNotEstablished { state } => {
                DecisionReason::CoverageNotEstablished { state }
            }
            Self::HistoryQueryBindingMismatch { detail } => {
                DecisionReason::HistoryQueryBindingMismatch { detail }
            }
            Self::StagedCandidateBindingMismatch { detail } => {
                DecisionReason::StagedCandidateBindingMismatch { detail }
            }
            Self::StagedBytesDigestMismatch {
                expected_sha256,
                actual_sha256,
            } => DecisionReason::StagedBytesDigestMismatch {
                expected_sha256,
                actual_sha256,
            },
            Self::StagingNotCompleted => DecisionReason::StagingNotCompleted,
            Self::CrossPolicyComparisonNotAuthorized {
                candidate_policy_id,
                compared_policy_id,
            } => DecisionReason::CrossPolicyComparisonNotAuthorized {
                candidate_policy_id,
                compared_policy_id,
            },
            Self::RestrictedCompositionMissing => DecisionReason::RestrictedCompositionMissing,
            Self::MissingExposureWitness { exposure_id } => {
                DecisionReason::MissingExposureWitness { exposure_id }
            }
            Self::ExposureWitnessMismatch {
                exposure_id,
                detail,
            } => DecisionReason::ExposureWitnessMismatch {
                exposure_id,
                detail,
            },
            Self::RestoredWinnerChangedValueBasis {
                component_id,
                detail,
            } => DecisionReason::RestoredWinnerChangedValueBasis {
                component_id,
                detail,
            },
            Self::CrossCutComparisonRequiresReview {
                component_id,
                cut_digest,
                reference_cut_digest,
            } => DecisionReason::CrossCutComparisonRequiresReview {
                component_id,
                cut_digest,
                reference_cut_digest,
            },
            Self::CandidateCellResolutionBlocked {
                component_id,
                cell_id,
                verdict,
                detail,
            } => DecisionReason::CandidateCellResolutionBlocked {
                component_id,
                cell_id,
                verdict,
                detail,
            },
            Self::ResidualPolicyMismatch { detail } => {
                DecisionReason::ResidualPolicyMismatch { detail }
            }
            Self::ResidualClassUndersizedCell {
                cell_id,
                residual_unit_count,
                min_required_units,
            } => DecisionReason::ResidualClassUndersizedCell {
                cell_id,
                residual_unit_count,
                min_required_units,
            },
            Self::ResidualClassBelowMinimum {
                cell_ids,
                observed_units,
                min_required_units,
            } => DecisionReason::ResidualClassBelowMinimum {
                cell_ids,
                observed_units,
                min_required_units,
            },
            Self::ResidualClassAtLowerBound {
                cell_ids,
                unit_count,
                class_total_minor_units,
                lower_bound_minor_units,
            } => DecisionReason::ResidualClassAtLowerBound {
                cell_ids,
                unit_count,
                class_total_minor_units,
                lower_bound_minor_units,
            },
            Self::ResidualClassAtUpperBound {
                cell_ids,
                unit_count,
                class_total_minor_units,
                upper_bound_minor_units,
            } => DecisionReason::ResidualClassAtUpperBound {
                cell_ids,
                unit_count,
                class_total_minor_units,
                upper_bound_minor_units,
            },
            Self::ResidualContributionOutOfRange {
                min_minor_units,
                max_minor_units,
                violating_unit_count,
            } => DecisionReason::ResidualContributionOutOfRange {
                min_minor_units,
                max_minor_units,
                violating_unit_count,
            },
            Self::ResidualIncompatibleBasis { cell_id, field } => {
                DecisionReason::ResidualIncompatibleBasis { cell_id, field }
            }
            Self::ResidualHeterogeneousBounds { cell_id } => {
                DecisionReason::ResidualHeterogeneousBounds { cell_id }
            }
            Self::ResidualInconsistentUnitContribution {
                cell_id,
                conflicting_unit_count,
            } => DecisionReason::ResidualInconsistentUnitContribution {
                cell_id,
                conflicting_unit_count,
            },
            Self::ResidualWorkBudgetExceeded {
                limit,
                observed,
                max,
            } => DecisionReason::ResidualWorkBudgetExceeded {
                limit,
                observed,
                max,
            },
            Self::ResidualArithmeticOverflow { context } => {
                DecisionReason::ResidualArithmeticOverflow { context }
            }
        })
    }
}

fn encode_delivery_intent(intent: &DeliveryIntentRecord) -> StoredDeliveryIntent {
    StoredDeliveryIntent {
        intent_id: intent.intent_id.clone(),
        intent_digest: intent.intent_digest.clone(),
        committed_generation: intent.committed_generation,
        request_id: intent.request_id.clone(),
        decision_id: intent.decision_id.clone(),
        principal: intent.principal.clone(),
        destination: intent.destination.clone(),
        audience: intent.audience.clone(),
        purpose: intent.purpose.clone(),
        policy_id: intent.policy_id.clone(),
        policy_revision: intent.policy_revision,
        policy_digest: intent.policy_digest.clone(),
        release_mode: intent.release_mode,
        staged_candidate_digest: intent.staged_candidate_digest.clone(),
        final_byte_digest: intent.final_byte_digest.clone(),
        final_byte_len: intent.final_byte_len,
        artifact_digest: intent.artifact_digest.clone(),
        distribution_digest: intent.distribution_digest.clone(),
        carrier_kind: intent.carrier_kind,
        applicable_domains: intent.applicable_domains.clone(),
        exposure_ids: intent.exposure_ids.clone(),
        state: intent.state.clone(),
    }
}

fn decode_delivery_intent(
    path: &Path,
    expected_id: &str,
    stored: StoredDeliveryIntent,
) -> Result<DeliveryIntentRecord, StoreError> {
    if stored.intent_id != expected_id {
        return Err(StoreError::CorruptedRecord {
            path: path.to_path_buf(),
            detail: format!(
                "delivery intent map key {expected_id:?} disagreed with intentId {:?}",
                stored.intent_id
            ),
        });
    }
    let intent = DeliveryIntentRecord {
        intent_id: stored.intent_id,
        intent_digest: stored.intent_digest,
        committed_generation: stored.committed_generation,
        request_id: stored.request_id,
        decision_id: stored.decision_id,
        principal: stored.principal,
        destination: stored.destination,
        audience: stored.audience,
        purpose: stored.purpose,
        policy_id: stored.policy_id,
        policy_revision: stored.policy_revision,
        policy_digest: stored.policy_digest,
        release_mode: stored.release_mode,
        staged_candidate_digest: stored.staged_candidate_digest,
        final_byte_digest: stored.final_byte_digest,
        final_byte_len: stored.final_byte_len,
        artifact_digest: stored.artifact_digest,
        distribution_digest: stored.distribution_digest,
        carrier_kind: stored.carrier_kind,
        applicable_domains: stored.applicable_domains,
        exposure_ids: stored.exposure_ids,
        state: stored.state,
    };
    Ok(intent)
}

/// Computes the canonical SHA-256 hex digest binding every evaluation- and commit-relevant
/// field of [`CommitCandidateInput`] to a [`super::records::SnapshotPreflight`].
pub(crate) fn compute_candidate_binding_digest(
    candidate: &CommitCandidateInput<'_>,
) -> Result<String, StoreError> {
    let queries_json: Result<Vec<JsonValue>, StoreError> = candidate
        .candidate_queries
        .iter()
        .map(|spec| {
            let query_val =
                serde_json::to_value(&spec.query).map_err(|e| StoreError::CorruptedRecord {
                    path: Path::new("<preflight-candidate>").to_path_buf(),
                    detail: format!(
                        "failed to serialize candidate QueryIr for preflight binding: {e}"
                    ),
                })?;
            Ok(json!({
                "datasetId": spec.dataset_id,
                "query": query_val,
                "hiddenJoins": spec.hidden_joins,
                "extraSurfaces": spec.extra_surfaces,
                "stableReferences": spec.stable_references,
            }))
        })
        .collect();

    let payload = json!({
        "requestId": candidate.request_id,
        "packageId": candidate.package_id,
        "artifactName": candidate.artifact_name,
        "authRequest": encode_auth_request_for_binding(candidate.auth_request),
        "catalogPair": {
            "baseDigest": candidate.catalog_pair.base_digest(),
            "companionDigest": candidate.catalog_pair.companion_digest(),
        },
        "candidateQueries": queries_json?,
        "auxiliaryAssociations": candidate.auxiliary_associations,
        "trustedAssociationLabels": candidate.trusted_association_labels,
        "coverage": candidate.coverage,
        "sourceCutDigests": candidate.source_cut_digests,
        "parentArtifactDigest": candidate.parent_artifact_digest,
        "scenarioDigest": candidate.scenario_digest,
        "overlayDigest": candidate.overlay_digest,
        "branchReceiptDigest": candidate.branch_receipt_digest,
        "stagedProjection": candidate.staged_projection.map(|proj| json!({
            "projectedClaimDigest": proj.projected_claim().claim_digest,
            "projectedBytesDigest": proj.projected_bytes_digest(),
            "projectionInventoryDigest": proj.byte_inventory().inventory_digest,
            "privateDerivationMappingDigest": proj.private_mapping().mapping_digest(),
        })),
        "historyRequest": encode_history_request_for_binding(candidate.history_request),
        "stagedCandidate": encode_staged_candidate_for_binding(candidate.staged_candidate),
        "restrictedComposition": candidate.restricted_composition.map(encode_restricted_composition_for_binding),
        "crossPolicyComparison": candidate.cross_policy_comparison.map(|cmp| json!({
            "comparedPolicyId": cmp.compared_policy_id,
            "comparedPolicyRevision": cmp.compared_policy_revision,
            "comparisonPermissionId": cmp.comparison_permission_id,
        })),
        "nonRestrictedWitness": candidate.non_restricted_witness.as_ref().map(encode_exposure_modeling),
    });
    Ok(domain_digest_hex(PREFLIGHT_CANDIDATE_DOMAIN, &payload)?)
}

fn encode_auth_request_for_binding(
    auth: &super::super::authority::ReleaseAuthRequest,
) -> JsonValue {
    json!({
        "policyId": auth.policy_id,
        "policyRevision": auth.policy_revision,
        "principal": auth.principal,
        "audience": auth.audience,
        "purpose": auth.purpose,
        "destination": auth.destination,
        "operation": auth.operation,
        "catalogPair": auth.catalog_pair,
        "providerNamespace": auth.provider_namespace,
        "scope": auth.scope,
        "mode": auth.mode,
        "requestedFields": auth.requested_fields,
        "requestedRelationships": auth.requested_relationships,
        "requestedTransformations": auth.requested_transformations,
        "outputShape": auth.output_shape,
        "template": auth.template,
        "distributionConditions": auth.distribution_conditions,
        "evaluatedAtEpochSecs": auth.evaluated_at_epoch_secs,
        "queryAccess": auth.query_access,
        "sessionExport": auth.session_export,
        "overlapResolution": auth.overlap_resolution,
        "historyAvailability": auth.history_availability,
        "activeReviewTriggers": auth.active_review_triggers,
    })
}

fn encode_history_request_for_binding(
    hreq: &super::super::history::HistoryQueryRequest,
) -> JsonValue {
    let watermark_check = match &hreq.watermark_check {
        HistoryWatermarkCheck::LedgerOnly => json!({ "kind": "ledger_only" }),
        HistoryWatermarkCheck::AtLeastSnapshot(desc) => json!({
            "kind": "at_least_snapshot",
            "snapshotDigest": desc.snapshot_digest(),
            "targetAudience": desc.target_audience(),
            "policyId": desc.policy_id(),
            "policyRevision": desc.policy_revision(),
            "overlapIndexGeneration": desc.overlap_index_generation(),
            "overlapIndexDigest": desc.overlap_index_digest(),
            "resolvedAudiences": desc.resolved_audiences(),
            "excludedDisjointAudiences": desc.excluded_disjoint_audiences(),
            "applicableDomainHeads": desc.applicable_domain_heads(),
            "includedExposureIds": desc.included_exposure_ids(),
        }),
        HistoryWatermarkCheck::RequireWatermarks(wms) => json!({
            "kind": "require_watermarks",
            "watermarks": wms,
        }),
    };
    json!({
        "targetAudience": hreq.target_audience,
        "policyId": hreq.policy_id,
        "policyRevision": hreq.policy_revision,
        "candidateCompositionDomain": hreq.candidate_composition_domain,
        "candidateArtifactName": hreq.candidate_artifact_name,
        "limits": hreq.limits,
        "watermarkCheck": watermark_check,
    })
}

fn encode_staged_candidate_for_binding(staged: StagedCandidateInput<'_>) -> JsonValue {
    match staged {
        StagedCandidateInput::Staged(cand) => json!({
            "kind": "staged",
            "candidateDigest": cand.candidate_digest(),
            "finalByteDigest": sha256_hex(cand.staged_bytes()),
            "finalByteLen": cand.staged_bytes().len(),
        }),
        StagedCandidateInput::Blocked(outcome) => json!({
            "kind": "blocked",
            "verdict": outcome.verdict(),
            "denyReasons": outcome
                .deny_reasons()
                .iter()
                .map(OwnedStagingBlockReason::from_reason)
                .collect::<Vec<_>>(),
            "reviewReasons": outcome
                .review_reasons()
                .iter()
                .map(OwnedStagingBlockReason::from_reason)
                .collect::<Vec<_>>(),
        }),
        StagedCandidateInput::NotReached => json!({ "kind": "not_reached" }),
    }
}

fn encode_restricted_composition_for_binding(
    comp: &super::super::decision::RestrictedCompositionInput,
) -> JsonValue {
    let cells: Vec<JsonValue> = comp
        .candidate_cells
        .iter()
        .map(|cell| {
            let value_basis = match &cell.value_basis {
                BranchValueBasis::FrozenContributions => json!({ "kind": "frozen_contributions" }),
                BranchValueBasis::RestoredEarlierWinner {
                    scenario_id,
                    detail,
                } => json!({
                    "kind": "restored_earlier_winner",
                    "scenarioId": scenario_id,
                    "detail": detail,
                }),
                BranchValueBasis::CrossCutComparison {
                    source_cut_digest,
                    equivalence_proof,
                } => json!({
                    "kind": "cross_cut_comparison",
                    "sourceCutDigest": source_cut_digest,
                    "equivalenceProof": equivalence_proof.as_ref().map(|p| json!({
                        "proofId": p.proof_id,
                        "attestedBy": p.attested_by,
                        "canonicalCutDigest": p.canonical_cut_digest,
                        "equivalentCutDigest": p.equivalent_cut_digest,
                        "measureName": p.measure_name,
                        "timeBasis": p.time_basis,
                        "unitSpec": p.unit_spec,
                    })),
                }),
            };
            let payload = match &cell.payload {
                CandidateCellPayload::Checked(checked) => json!({
                    "kind": "checked",
                    "cell": encode_checked_cell(checked),
                }),
                CandidateCellPayload::BlockedResolution {
                    cell_id,
                    verdict,
                    reasons,
                } => json!({
                    "kind": "blocked_resolution",
                    "cellId": cell_id,
                    "verdict": verdict,
                    "reasons": reasons
                        .iter()
                        .map(encode_unit_resolution_reason_for_binding)
                        .collect::<Vec<_>>(),
                }),
            };
            json!({
                "componentId": cell.component_id,
                "role": cell.role,
                "valueBasis": value_basis,
                "payload": payload,
            })
        })
        .collect();
    let known_units: Vec<StoredKnownUnit> = comp
        .additional_known_units
        .iter()
        .map(encode_known_unit)
        .collect();
    json!({
        "cutDigest": comp.cut_digest,
        "measureName": comp.measure_name,
        "timeBasis": comp.time_basis,
        "unitSpec": comp.unit_spec,
        "candidateCells": cells,
        "additionalKnownUnits": known_units,
    })
}

fn encode_unit_resolution_reason_for_binding(reason: &UnitResolutionReason) -> JsonValue {
    match reason {
        UnitResolutionReason::MissingUnitKey { field_id } => json!({
            "kind": "missing_unit_key",
            "fieldId": field_id,
        }),
        UnitResolutionReason::UnresolvedUnitMapping { detail } => json!({
            "kind": "unresolved_unit_mapping",
            "detail": detail,
        }),
        UnitResolutionReason::KnownFanout { detail } => json!({
            "kind": "known_fanout",
            "detail": detail,
        }),
        UnitResolutionReason::DuplicateGrainFanout { duplicate_count } => json!({
            "kind": "duplicate_grain_fanout",
            "duplicateCount": duplicate_count,
        }),
        UnitResolutionReason::DuplicateUnitContribution { duplicate_count } => json!({
            "kind": "duplicate_unit_contribution",
            "duplicateCount": duplicate_count,
        }),
        UnitResolutionReason::InvalidPreaggregationCertificate { detail } => json!({
            "kind": "invalid_preaggregation_certificate",
            "detail": detail,
        }),
        UnitResolutionReason::ContributionOutOfRange {
            min_minor_units,
            max_minor_units,
            violating_unit_count,
        } => json!({
            "kind": "contribution_out_of_range",
            "minMinorUnits": min_minor_units.to_string(),
            "maxMinorUnits": max_minor_units.to_string(),
            "violatingUnitCount": violating_unit_count,
        }),
        UnitResolutionReason::InsufficientDistinctUnits {
            observed_distinct_units,
            min_required_units,
        } => json!({
            "kind": "insufficient_distinct_units",
            "observedDistinctUnits": observed_distinct_units,
            "minRequiredUnits": min_required_units,
        }),
        UnitResolutionReason::WorkBudgetExceeded {
            limit,
            observed,
            max,
        } => json!({
            "kind": "work_budget_exceeded",
            "limit": limit,
            "observed": observed,
            "max": max,
        }),
        UnitResolutionReason::ArithmeticOverflow { context } => json!({
            "kind": "arithmetic_overflow",
            "context": context,
        }),
    }
}
