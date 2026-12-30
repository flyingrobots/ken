//! Cross-table integrity verification and crash-recovery audit for the protected
//! transactional publisher store (`RFC 12` §5, `DC06`, `U09`).
//!
//! Fails closed on any missing decision for an exposure, non-`Allow` exposure,
//! missing/mismatched witness, missing/corrupted blob, corrupted partition chain,
//! violated watermark, broken transaction chain, or inconsistent delivery intent.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ken_canon::domain_digest_hex;
use serde_json::json;

use crate::v2::sha256_hex;

use super::super::authority::ReleaseVerdict;
use super::super::history::{
    DOMAIN_HEAD_DOMAIN, ExposureKind, LedgerPartition, PartitionRestoreState, PriorExposureRecord,
    WitnessAvailability,
};
use super::codec::{DecodedStoreState, HeadPayload, TxPayload, decode_envelope};
use super::error::{IntegrityViolation, StoreError};
use super::fs_ops::{list_sorted_filenames, read_bounded_file};
use super::records::{
    DeliveryAttemptKind, DeliveryAttemptRecord, DeliveryIntentRecord, DeliveryIntentState,
    RecoveryReport, STORE_TX_DOMAIN, StoreLimits,
};

/// Validates numeric lifecycle invariants for `state` against its committed `intent`.
pub(crate) fn validate_delivery_intent_state(
    intent: &DeliveryIntentRecord,
    state: &DeliveryIntentState,
) -> Result<(), String> {
    let Ok(expected_bytes) = u64::try_from(intent.final_byte_len()) else {
        return Err("committed final_byte_len exceeds u64 range".to_owned());
    };
    match state {
        DeliveryIntentState::Delivered {
            attempt_count,
            bytes_delivered,
        } => {
            if *attempt_count == 0 {
                return Err("Delivered state requires attempt_count >= 1".to_owned());
            }
            if *bytes_delivered != expected_bytes {
                return Err(format!(
                    "Delivered state requires bytes_delivered == {expected_bytes}, observed {bytes_delivered}"
                ));
            }
            Ok(())
        }
        DeliveryIntentState::InProgress {
            attempt_count,
            bytes_written,
        } => {
            if *attempt_count == 0 {
                return Err("InProgress state requires attempt_count >= 1".to_owned());
            }
            if *bytes_written > expected_bytes {
                return Err(format!(
                    "InProgress state requires bytes_written <= {expected_bytes}, observed {bytes_written}"
                ));
            }
            Ok(())
        }
        DeliveryIntentState::Pending
        | DeliveryIntentState::BlockedOnReauthorization { .. }
        | DeliveryIntentState::AmbiguousCommit { .. } => Ok(()),
    }
}

/// Validates identity, attempt-number, byte-count, and state invariants on a
/// [`DeliveryAttemptRecord`] relative to its committed [`DeliveryIntentRecord`].
pub(crate) fn validate_delivery_attempt_record(
    intent: &DeliveryIntentRecord,
    record: &DeliveryAttemptRecord,
) -> Result<(), String> {
    let Ok(expected_bytes) = u64::try_from(intent.final_byte_len()) else {
        return Err("committed final_byte_len exceeds u64 range".to_owned());
    };
    if record.intent_id != intent.intent_id() {
        return Err(format!(
            "attempt intent_id {:?} disagreed with committed intent_id {:?}",
            record.intent_id,
            intent.intent_id()
        ));
    }
    if record.request_id != intent.request_id() {
        return Err(format!(
            "attempt request_id {:?} disagreed with committed request_id {:?}",
            record.request_id,
            intent.request_id()
        ));
    }
    if record.destination != intent.destination() {
        return Err(format!(
            "attempt destination {:?} disagreed with committed destination {:?}",
            record.destination,
            intent.destination()
        ));
    }
    if record.bytes_written_this_attempt > expected_bytes {
        return Err(format!(
            "attempt bytes_written_this_attempt {} exceeded committed final_byte_len {expected_bytes}",
            record.bytes_written_this_attempt
        ));
    }

    match record.kind {
        DeliveryAttemptKind::Started => {
            if record.attempt_number == 0 {
                return Err("Started attempt requires attempt_number >= 1".to_owned());
            }
            if record.bytes_written_this_attempt != 0 {
                return Err(format!(
                    "Started attempt requires bytes_written_this_attempt == 0, observed {}",
                    record.bytes_written_this_attempt
                ));
            }
        }
        DeliveryAttemptKind::PartialTransfer | DeliveryAttemptKind::AmbiguousSinkOutcome => {
            if record.attempt_number == 0 {
                return Err(format!(
                    "{:?} attempt requires attempt_number >= 1",
                    record.kind
                ));
            }
        }
        DeliveryAttemptKind::Delivered => {
            if record.attempt_number == 0 {
                return Err("Delivered attempt requires attempt_number >= 1".to_owned());
            }
            if record.bytes_written_this_attempt != expected_bytes {
                return Err(format!(
                    "Delivered attempt requires bytes_written_this_attempt == {expected_bytes}, observed {}",
                    record.bytes_written_this_attempt
                ));
            }
        }
        DeliveryAttemptKind::BlockedOnReauthorization
        | DeliveryAttemptKind::BlockedAmbiguousCommit
        | DeliveryAttemptKind::FlaggedAmbiguousCommit
        | DeliveryAttemptKind::ReconciledAmbiguousCommit => {
            if record.attempt_number != 0 {
                return Err(format!(
                    "{:?} record requires attempt_number == 0, observed {}",
                    record.kind, record.attempt_number
                ));
            }
            if record.bytes_written_this_attempt != 0 {
                return Err(format!(
                    "{:?} record requires bytes_written_this_attempt == 0, observed {}",
                    record.kind, record.bytes_written_this_attempt
                ));
            }
        }
    }

    validate_delivery_intent_state(intent, &record.state_before)
        .map_err(|detail| format!("invalid state_before: {detail}"))?;
    validate_delivery_intent_state(intent, &record.state_after)
        .map_err(|detail| format!("invalid state_after: {detail}"))?;
    validate_delivery_attempt_state_transition(record, expected_bytes)?;
    Ok(())
}

const fn is_active_non_terminal_state(state: &DeliveryIntentState) -> bool {
    matches!(
        state,
        DeliveryIntentState::Pending
            | DeliveryIntentState::InProgress { .. }
            | DeliveryIntentState::BlockedOnReauthorization { .. }
    )
}

fn validate_delivery_attempt_state_transition(
    record: &DeliveryAttemptRecord,
    expected_bytes: u64,
) -> Result<(), String> {
    let valid = match record.kind {
        DeliveryAttemptKind::Started => {
            is_active_non_terminal_state(&record.state_before)
                && matches!(
                    record.state_after,
                    DeliveryIntentState::InProgress {
                        attempt_count,
                        bytes_written: 0,
                    } if attempt_count == record.attempt_number
                )
        }
        DeliveryAttemptKind::PartialTransfer | DeliveryAttemptKind::AmbiguousSinkOutcome => {
            matches!(
                (&record.state_before, &record.state_after),
                (
                    DeliveryIntentState::InProgress {
                        attempt_count: prior_attempt,
                        bytes_written: prior_bytes,
                    },
                    DeliveryIntentState::InProgress {
                        attempt_count: next_attempt,
                        bytes_written,
                    },
                ) if *prior_attempt == record.attempt_number
                    && *next_attempt == record.attempt_number
                    && *bytes_written == record.bytes_written_this_attempt
                    && *bytes_written >= *prior_bytes
            )
        }
        DeliveryAttemptKind::Delivered => {
            let before_ok = matches!(record.state_before, DeliveryIntentState::Pending)
                || matches!(
                    record.state_before,
                    DeliveryIntentState::InProgress { attempt_count, .. }
                        if attempt_count == record.attempt_number
                );
            before_ok
                && matches!(
                    record.state_after,
                    DeliveryIntentState::Delivered {
                        attempt_count,
                        bytes_delivered,
                    } if attempt_count == record.attempt_number && bytes_delivered == expected_bytes
                )
        }
        DeliveryAttemptKind::BlockedOnReauthorization => {
            is_active_non_terminal_state(&record.state_before)
                && matches!(
                    record.state_after,
                    DeliveryIntentState::BlockedOnReauthorization { .. }
                )
        }
        DeliveryAttemptKind::BlockedAmbiguousCommit => {
            matches!(
                record.state_before,
                DeliveryIntentState::AmbiguousCommit { .. }
            ) && record.state_before == record.state_after
        }
        DeliveryAttemptKind::FlaggedAmbiguousCommit => {
            is_active_non_terminal_state(&record.state_before)
                && matches!(
                    record.state_after,
                    DeliveryIntentState::AmbiguousCommit { .. }
                )
        }
        DeliveryAttemptKind::ReconciledAmbiguousCommit => {
            matches!(
                record.state_before,
                DeliveryIntentState::AmbiguousCommit { .. }
            ) && matches!(
                record.state_after,
                DeliveryIntentState::Pending
                    | DeliveryIntentState::BlockedOnReauthorization { .. }
                    | DeliveryIntentState::AmbiguousCommit { .. }
                    | DeliveryIntentState::Delivered { .. }
            )
        }
    };
    if !valid {
        return Err(format!(
            "{:?} record (attempt={}, bytes={}) inconsistent with state transition {:?} -> {:?}",
            record.kind,
            record.attempt_number,
            record.bytes_written_this_attempt,
            record.state_before,
            record.state_after
        ));
    }
    Ok(())
}

/// Extracts the transfer attempt count embedded in `state` (`0` for states without one).
pub(crate) const fn attempt_count_from_state(state: &DeliveryIntentState) -> u64 {
    match state {
        DeliveryIntentState::InProgress { attempt_count, .. }
        | DeliveryIntentState::Delivered { attempt_count, .. } => *attempt_count,
        DeliveryIntentState::Pending
        | DeliveryIntentState::BlockedOnReauthorization { .. }
        | DeliveryIntentState::AmbiguousCommit { .. } => 0,
    }
}

/// Computes the highest transfer attempt count recorded across `attempts`, including
/// `attempt_number`, `state_before`, and `state_after` of every record (`CR-3`).
pub(crate) fn highest_attempt_in_log(attempts: &[DeliveryAttemptRecord]) -> u64 {
    attempts
        .iter()
        .map(|a| {
            a.attempt_number
                .max(attempt_count_from_state(&a.state_before))
                .max(attempt_count_from_state(&a.state_after))
        })
        .max()
        .unwrap_or(0)
}

/// Computes the highest recorded transfer attempt number across `intent.state()` and `attempts`.
pub(crate) fn highest_transfer_attempt_for_intent(
    intent: &DeliveryIntentRecord,
    attempts: &[DeliveryAttemptRecord],
) -> u64 {
    attempt_count_from_state(intent.state()).max(highest_attempt_in_log(attempts))
}

/// Formats the canonical sealed transaction filename for `generation`.
pub(crate) fn tx_filename(generation: u64) -> String {
    format!("gen-{generation:020}.tx")
}

/// Formats the canonical sealed state snapshot filename for `generation`.
pub(crate) fn state_filename(generation: u64) -> String {
    format!("gen-{generation:020}.state")
}

/// Verifies every cross-table invariant, hash chain, witness binding, blob digest,
/// and sealed transaction chain for `state` at `head`, returning a [`RecoveryReport`]
/// or failing closed with [`StoreError::IntegrityCheckFailed`].
pub(crate) fn verify_store_integrity(
    root: &Path,
    head: &HeadPayload,
    state: &DecodedStoreState,
    limits: StoreLimits,
    cleaned_temp_files: Vec<String>,
) -> Result<RecoveryReport, StoreError> {
    let mut violations = BTreeSet::new();

    if state.store_id != head.store_id || state.generation != head.generation {
        violations.insert(IntegrityViolation::TransactionChainBroken {
            generation: head.generation,
            detail: "HEAD store_id or generation disagreed with state snapshot".to_owned(),
        });
    }

    if let Some(min_gen) = state.ledger.min_expected_overlap_generation()
        && state.overlap_index.generation() < min_gen
    {
        violations.insert(IntegrityViolation::OverlapIndexCorrupted {
            detail: format!(
                "overlap generation {} regressed below min expected {min_gen}",
                state.overlap_index.generation()
            ),
        });
    }

    let mut exposures_by_decision: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut all_exposures: BTreeMap<&str, &PriorExposureRecord> = BTreeMap::new();

    verify_partitions_and_exposures(
        state,
        &mut exposures_by_decision,
        &mut all_exposures,
        &mut violations,
    )?;
    verify_decisions(state, &exposures_by_decision, &mut violations);
    verify_delivery_intents(
        root,
        state,
        &exposures_by_decision,
        &all_exposures,
        limits,
        &mut violations,
    )?;
    verify_delivery_attempts(state, &mut violations);
    verify_request_bindings(state, &mut violations);
    verify_transaction_chain(root, head, limits, &mut violations)?;

    if !violations.is_empty() {
        return Err(StoreError::IntegrityCheckFailed {
            violations: violations.into_iter().collect(),
        });
    }

    let uncommitted_trailing_files_detected = detect_trailing_files(root, head.generation)?;
    let unreferenced_blobs_detected = detect_unreferenced_blobs(root, state)?;

    Ok(RecoveryReport {
        committed_generation: head.generation,
        state_digest: head.state_digest.clone(),
        tx_digest: head.tx_digest.clone(),
        verified_domain_count: state.ledger.partitions().len(),
        verified_exposure_count: all_exposures.len(),
        verified_decision_count: state.decisions.len(),
        verified_delivery_intent_count: state.delivery_intents.len(),
        aborted_temp_files_cleaned: cleaned_temp_files,
        uncommitted_trailing_files_detected,
        unreferenced_blobs_detected,
    })
}

fn verify_partitions_and_exposures<'a>(
    state: &'a DecodedStoreState,
    exposures_by_decision: &mut BTreeMap<&'a str, BTreeSet<&'a str>>,
    all_exposures: &mut BTreeMap<&'a str, &'a PriorExposureRecord>,
    violations: &mut BTreeSet<IntegrityViolation>,
) -> Result<(), StoreError> {
    for (domain_id, partition) in state.ledger.partitions() {
        verify_single_partition_chain(domain_id, partition, state, violations)?;
        for exp in partition.exposures() {
            all_exposures.insert(exp.exposure_id.as_str(), exp);
            exposures_by_decision
                .entry(exp.decision_id.as_str())
                .or_default()
                .insert(exp.exposure_id.as_str());
            verify_exposure_decision_and_witness(domain_id, exp, state, violations);
        }
    }
    for (domain_id, wm) in state.ledger.watermarks() {
        if wm.min_expected_sequence > 0 && !state.ledger.partitions().contains_key(domain_id) {
            violations.insert(IntegrityViolation::PartitionWatermarkViolated {
                domain_id: domain_id.clone(),
                expected_min_sequence: wm.min_expected_sequence,
                observed_sequence: 0,
            });
        }
    }
    for domain_id in state.ledger.expected_domains() {
        if !state.ledger.partitions().contains_key(domain_id) {
            violations.insert(IntegrityViolation::PartitionChainCorrupted {
                domain_id: domain_id.clone(),
                detail: "expected domain partition missing from ledger".to_owned(),
            });
        }
    }
    Ok(())
}

fn verify_single_partition_chain(
    domain_id: &str,
    partition: &LedgerPartition,
    state: &DecodedStoreState,
    violations: &mut BTreeSet<IntegrityViolation>,
) -> Result<(), StoreError> {
    if partition.restore_state() != &PartitionRestoreState::Complete {
        violations.insert(IntegrityViolation::PartitionChainCorrupted {
            domain_id: domain_id.to_owned(),
            detail: format!("partition restore state is {:?}", partition.restore_state()),
        });
    }
    let mut head_digest = genesis_head_digest(domain_id)?;
    let mut digests_by_seq = BTreeMap::from([(0u64, head_digest.clone())]);
    let mut expected_seq = 1u64;
    for exp in partition.exposures() {
        if exp.domain_id != domain_id {
            violations.insert(IntegrityViolation::PartitionChainCorrupted {
                domain_id: domain_id.to_owned(),
                detail: format!(
                    "exposure {:?} declared domain {:?}",
                    exp.exposure_id, exp.domain_id
                ),
            });
        }
        if exp.sequence != expected_seq {
            violations.insert(IntegrityViolation::PartitionChainCorrupted {
                domain_id: domain_id.to_owned(),
                detail: format!(
                    "expected sequence {expected_seq}, observed {}",
                    exp.sequence
                ),
            });
        }
        let exp_digest = exp.canonical_digest()?;
        head_digest = chain_head_digest(domain_id, &head_digest, exp.sequence, &exp_digest)?;
        digests_by_seq.insert(exp.sequence, head_digest.clone());
        expected_seq = expected_seq.saturating_add(1);
    }
    let actual_seq = partition.exposures().last().map_or(0, |e| e.sequence);
    if actual_seq != partition.claimed_head_sequence()
        || head_digest != partition.claimed_head_digest()
    {
        violations.insert(IntegrityViolation::PartitionChainCorrupted {
            domain_id: domain_id.to_owned(),
            detail: "claimed head sequence or chained head digest disagreed with exposures"
                .to_owned(),
        });
    }
    if let Some(wm) = state.ledger.watermarks().get(domain_id) {
        if actual_seq < wm.min_expected_sequence {
            violations.insert(IntegrityViolation::PartitionWatermarkViolated {
                domain_id: domain_id.to_owned(),
                expected_min_sequence: wm.min_expected_sequence,
                observed_sequence: actual_seq,
            });
        } else if let Some(expected_wm_digest) = &wm.expected_head_digest
            && digests_by_seq
                .get(&wm.min_expected_sequence)
                .map(String::as_str)
                != Some(expected_wm_digest.as_str())
        {
            violations.insert(IntegrityViolation::PartitionChainCorrupted {
                domain_id: domain_id.to_owned(),
                detail: format!(
                    "head digest at watermark sequence {} diverged",
                    wm.min_expected_sequence
                ),
            });
        }
    }
    Ok(())
}

fn verify_exposure_decision_and_witness(
    domain_id: &str,
    exp: &PriorExposureRecord,
    state: &DecodedStoreState,
    violations: &mut BTreeSet<IntegrityViolation>,
) {
    match state.decisions.get(&exp.decision_id) {
        None => {
            violations.insert(IntegrityViolation::OrphanExposureWithoutDecision {
                domain_id: domain_id.to_owned(),
                exposure_id: exp.exposure_id.clone(),
                decision_id: exp.decision_id.clone(),
            });
        }
        Some(entry) => {
            if entry.decision.verdict() != ReleaseVerdict::Allow {
                violations.insert(IntegrityViolation::ExposureReferencesNonAllowDecision {
                    domain_id: domain_id.to_owned(),
                    exposure_id: exp.exposure_id.clone(),
                    decision_id: exp.decision_id.clone(),
                    verdict: entry.decision.verdict(),
                });
            }
            if let Some(heads) = entry.decision.ordered_domain_heads_read()
                && let Some(bound) = heads.iter().find(|h| h.domain_id == domain_id)
                && bound.head_sequence >= exp.sequence
            {
                violations.insert(IntegrityViolation::DecisionContainsPostCommitHead {
                    decision_id: exp.decision_id.clone(),
                    domain_id: domain_id.to_owned(),
                });
            }
        }
    }

    let witness_required = matches!(exp.kind, ExposureKind::RestrictedAggregate { .. })
        || matches!(exp.witness, WitnessAvailability::Present { .. });
    if witness_required {
        match state.witness_store.get(&exp.exposure_id) {
            None => {
                violations.insert(IntegrityViolation::MissingOrMismatchedWitness {
                    domain_id: domain_id.to_owned(),
                    exposure_id: exp.exposure_id.clone(),
                    detail: "protected witness missing from witness store".to_owned(),
                });
            }
            Some(wit) => {
                if let ExposureKind::RestrictedAggregate {
                    membership_witness_id,
                } = &exp.kind
                    && wit.witness_id() != membership_witness_id
                {
                    violations.insert(IntegrityViolation::MissingOrMismatchedWitness {
                        domain_id: domain_id.to_owned(),
                        exposure_id: exp.exposure_id.clone(),
                        detail: "witness_id disagreed with exposure membership_witness_id"
                            .to_owned(),
                    });
                }
                match &exp.witness {
                    WitnessAvailability::Present { witness_digest } => {
                        if wit.witness_digest() != witness_digest {
                            violations.insert(IntegrityViolation::MissingOrMismatchedWitness {
                                domain_id: domain_id.to_owned(),
                                exposure_id: exp.exposure_id.clone(),
                                detail: "witness digest disagreed with exposure witness_digest"
                                    .to_owned(),
                            });
                        }
                    }
                    WitnessAvailability::Missing { .. } | WitnessAvailability::NotRequired => {
                        violations.insert(IntegrityViolation::MissingOrMismatchedWitness {
                            domain_id: domain_id.to_owned(),
                            exposure_id: exp.exposure_id.clone(),
                            detail: "exposure witness availability was not Present".to_owned(),
                        });
                    }
                }
            }
        }
    }
}

fn verify_decisions(
    state: &DecodedStoreState,
    exposures_by_decision: &BTreeMap<&str, BTreeSet<&str>>,
    violations: &mut BTreeSet<IntegrityViolation>,
) {
    let mut intents_by_decision: BTreeMap<&str, usize> = BTreeMap::new();
    for intent in state.delivery_intents.values() {
        let count = intents_by_decision.entry(intent.decision_id()).or_insert(0);
        *count = count.saturating_add(1);
    }

    for (dec_id, entry) in &state.decisions {
        if entry.decision.decision_digest() != dec_id {
            violations.insert(IntegrityViolation::DecisionDigestMismatch {
                decision_id: dec_id.clone(),
            });
        }
        let ledger_exps = exposures_by_decision.get(dec_id.as_str());
        let exp_count = ledger_exps.map_or(0, BTreeSet::len);
        let intent_count = intents_by_decision
            .get(dec_id.as_str())
            .copied()
            .unwrap_or(0);

        match entry.decision.verdict() {
            ReleaseVerdict::Allow => {
                if entry.decision.authorization_snapshot().is_none() {
                    violations.insert(
                        IntegrityViolation::AllowDecisionMissingAuthorizationSnapshot {
                            decision_id: dec_id.clone(),
                        },
                    );
                }
                let entry_exps: BTreeSet<&str> =
                    entry.exposure_ids.iter().map(String::as_str).collect();
                let exposures_match =
                    ledger_exps.is_some_and(|actual| !actual.is_empty() && actual == &entry_exps);
                if !exposures_match {
                    violations.insert(IntegrityViolation::AllowDecisionMissingExposure {
                        decision_id: dec_id.clone(),
                    });
                }
                let intent_valid = entry
                    .delivery_intent_id
                    .as_deref()
                    .and_then(|iid| state.delivery_intents.get(iid))
                    .is_some_and(|i| i.decision_id() == dec_id);
                if !intent_valid || intent_count != 1 {
                    violations.insert(IntegrityViolation::AllowDecisionMissingDeliveryIntent {
                        decision_id: dec_id.clone(),
                    });
                }
            }
            ReleaseVerdict::Deny | ReleaseVerdict::Review => {
                if exp_count > 0
                    || !entry.exposure_ids.is_empty()
                    || intent_count > 0
                    || entry.delivery_intent_id.is_some()
                {
                    violations.insert(IntegrityViolation::RefusalDecisionHasEffects {
                        decision_id: dec_id.clone(),
                        verdict: entry.decision.verdict(),
                        exposure_count: exp_count.max(entry.exposure_ids.len()),
                        intent_count: intent_count
                            .max(usize::from(entry.delivery_intent_id.is_some())),
                    });
                }
            }
        }
    }
}

fn verify_delivery_intents(
    root: &Path,
    state: &DecodedStoreState,
    exposures_by_decision: &BTreeMap<&str, BTreeSet<&str>>,
    all_exposures: &BTreeMap<&str, &PriorExposureRecord>,
    limits: StoreLimits,
    violations: &mut BTreeSet<IntegrityViolation>,
) -> Result<(), StoreError> {
    let blobs_dir = root.join("blobs");
    for (intent_id, intent) in &state.delivery_intents {
        match intent.compute_digest() {
            Ok(recomputed) if recomputed == intent.intent_digest() => {}
            _ => {
                violations.insert(IntegrityViolation::DeliveryIntentDigestMismatch {
                    intent_id: intent_id.clone(),
                });
            }
        }
        if let Err(detail) = validate_delivery_intent_state(intent, intent.state()) {
            violations.insert(IntegrityViolation::DeliveryIntentInvalidState {
                intent_id: intent_id.clone(),
                detail,
            });
        }
        let max_logged_attempt = state
            .delivery_attempts
            .get(intent_id)
            .map_or(0, |recs| highest_attempt_in_log(recs));
        match intent.state() {
            DeliveryIntentState::InProgress { attempt_count, .. }
            | DeliveryIntentState::Delivered { attempt_count, .. }
                if *attempt_count < max_logged_attempt =>
            {
                violations.insert(IntegrityViolation::DeliveryIntentInvalidState {
                    intent_id: intent_id.clone(),
                    detail: format!(
                        "intent state attempt_count {attempt_count} fell below highest logged attempt {max_logged_attempt}"
                    ),
                });
            }
            _ => {}
        }
        let allow_decision_ok = state
            .decisions
            .get(intent.decision_id())
            .is_some_and(|d| d.decision.verdict() == ReleaseVerdict::Allow);
        if !allow_decision_ok {
            violations.insert(IntegrityViolation::DeliveryIntentWithoutAllowDecision {
                intent_id: intent_id.clone(),
                decision_id: intent.decision_id().to_owned(),
            });
        }
        if intent.exposure_ids().is_empty() {
            violations.insert(IntegrityViolation::DeliveryIntentMissingExposure {
                intent_id: intent_id.clone(),
                exposure_id: "<none>".to_owned(),
            });
        }
        for exp_id in intent.exposure_ids() {
            let matches = all_exposures
                .get(exp_id.as_str())
                .is_some_and(|e| e.decision_id == intent.decision_id());
            if !matches {
                violations.insert(IntegrityViolation::DeliveryIntentMissingExposure {
                    intent_id: intent_id.clone(),
                    exposure_id: exp_id.clone(),
                });
            }
        }
        if let Some(decision_exposures) = exposures_by_decision.get(intent.decision_id()) {
            for &exp_id in decision_exposures {
                if !intent.exposure_ids().contains(exp_id) {
                    violations.insert(IntegrityViolation::DeliveryIntentMissingExposure {
                        intent_id: intent_id.clone(),
                        exposure_id: exp_id.to_owned(),
                    });
                }
            }
        }
        verify_delivery_intent_blob(&blobs_dir, intent_id, intent, limits, violations)?;
    }
    Ok(())
}

fn verify_delivery_intent_blob(
    blobs_dir: &Path,
    intent_id: &str,
    intent: &DeliveryIntentRecord,
    limits: StoreLimits,
    violations: &mut BTreeSet<IntegrityViolation>,
) -> Result<(), StoreError> {
    let blob_path = blobs_dir.join(format!("{}.blob", intent.final_byte_digest()));
    match read_bounded_file(&blob_path, limits.max_blob_bytes) {
        Ok(bytes) => {
            let actual_sha = sha256_hex(&bytes);
            if bytes.len() != intent.final_byte_len() || actual_sha != intent.final_byte_digest() {
                violations.insert(IntegrityViolation::DeliveryIntentMissingOrCorruptedBlob {
                    intent_id: intent_id.to_owned(),
                    expected_sha256: intent.final_byte_digest().to_owned(),
                    detail: format!(
                        "blob size/digest mismatch: observed len={}, sha256={actual_sha}",
                        bytes.len()
                    ),
                });
            }
        }
        Err(
            err @ (StoreError::InsecurePermissions { .. } | StoreError::DisallowedFileType { .. }),
        ) => return Err(err),
        Err(err) => {
            violations.insert(IntegrityViolation::DeliveryIntentMissingOrCorruptedBlob {
                intent_id: intent_id.to_owned(),
                expected_sha256: intent.final_byte_digest().to_owned(),
                detail: err.to_string(),
            });
        }
    }
    Ok(())
}

fn verify_delivery_attempts(
    state: &DecodedStoreState,
    violations: &mut BTreeSet<IntegrityViolation>,
) {
    for (intent_id, records) in &state.delivery_attempts {
        let Some(intent) = state.delivery_intents.get(intent_id) else {
            violations.insert(IntegrityViolation::OrphanDeliveryAttempt {
                intent_id: intent_id.clone(),
            });
            continue;
        };
        let mut highest_seen_attempt = 0u64;
        for (attempt_index, record) in records.iter().enumerate() {
            if let Err(detail) = validate_delivery_attempt_record(intent, record) {
                violations.insert(IntegrityViolation::InvalidDeliveryAttemptRecord {
                    intent_id: intent_id.clone(),
                    attempt_index,
                    detail,
                });
            } else if record.kind == DeliveryAttemptKind::Started {
                let prior_floor =
                    highest_seen_attempt.max(attempt_count_from_state(&record.state_before));
                if record.attempt_number <= prior_floor {
                    violations.insert(IntegrityViolation::InvalidDeliveryAttemptRecord {
                        intent_id: intent_id.clone(),
                        attempt_index,
                        detail: format!(
                            "Started attempt_number {} must strictly exceed prior seen attempt {prior_floor}",
                            record.attempt_number
                        ),
                    });
                }
            }
            highest_seen_attempt = highest_seen_attempt
                .max(record.attempt_number)
                .max(attempt_count_from_state(&record.state_before))
                .max(attempt_count_from_state(&record.state_after));
        }
    }
}

fn verify_request_bindings(
    state: &DecodedStoreState,
    violations: &mut BTreeSet<IntegrityViolation>,
) {
    for (req_id, binding) in &state.request_bindings {
        if binding.request_id != *req_id {
            violations.insert(IntegrityViolation::RequestBindingInconsistent {
                request_id: req_id.clone(),
                detail: "request_bindings key disagreed with binding.request_id".to_owned(),
            });
            continue;
        }
        if !request_binding_matches_decision_and_intent(state, binding) {
            violations.insert(IntegrityViolation::RequestBindingInconsistent {
                request_id: req_id.clone(),
                detail: "request binding did not match its committed Allow decision and intent"
                    .to_owned(),
            });
        }
    }

    for (dec_id, entry) in &state.decisions {
        if entry.decision.verdict() != ReleaseVerdict::Allow {
            continue;
        }
        let req_id = entry.decision.request_id();
        let binding_present = state
            .request_bindings
            .get(req_id)
            .is_some_and(|b| b.decision_id == *dec_id);
        if !binding_present {
            violations.insert(IntegrityViolation::RequestBindingInconsistent {
                request_id: req_id.to_owned(),
                detail: format!(
                    "committed Allow decision {dec_id} missing matching request binding"
                ),
            });
        }
    }
}

fn request_binding_matches_decision_and_intent(
    state: &DecodedStoreState,
    binding: &super::records::CommittedRequestBinding,
) -> bool {
    let Some(entry) = state.decisions.get(&binding.decision_id) else {
        return false;
    };
    let Some(intent) = state.delivery_intents.get(&binding.delivery_intent_id) else {
        return false;
    };
    let dec = &entry.decision;
    let staged_ok = dec.staged_subject().is_some_and(|s| {
        s.staged_candidate_digest == binding.staged_candidate_digest
            && s.final_byte_digest == binding.final_byte_digest
            && s.final_byte_len == binding.final_byte_len
    });
    let dec_ok = dec.verdict() == ReleaseVerdict::Allow
        && dec.request_id() == binding.request_id
        && dec.principal() == binding.principal
        && dec.destination() == binding.destination
        && dec.audience() == binding.audience
        && dec.purpose() == binding.purpose
        && dec.policy_id() == binding.policy_id
        && dec.policy_revision() == binding.policy_revision
        && dec.policy_digest() == Some(binding.policy_digest.as_str())
        && staged_ok
        && entry.delivery_intent_id.as_deref() == Some(binding.delivery_intent_id.as_str())
        && entry.exposure_ids == binding.exposure_ids;
    let intent_ok = intent.intent_id() == binding.delivery_intent_id
        && intent.request_id() == binding.request_id
        && intent.decision_id() == binding.decision_id
        && intent.principal() == binding.principal
        && intent.destination() == binding.destination
        && intent.audience() == binding.audience
        && intent.purpose() == binding.purpose
        && intent.policy_id() == binding.policy_id
        && intent.policy_revision() == binding.policy_revision
        && intent.policy_digest() == binding.policy_digest
        && intent.staged_candidate_digest() == binding.staged_candidate_digest
        && intent.final_byte_digest() == binding.final_byte_digest
        && intent.final_byte_len() == binding.final_byte_len
        && intent.exposure_ids() == &binding.exposure_ids;
    dec_ok && intent_ok
}

fn verify_transaction_chain(
    root: &Path,
    head: &HeadPayload,
    limits: StoreLimits,
    violations: &mut BTreeSet<IntegrityViolation>,
) -> Result<(), StoreError> {
    let tx_dir = root.join("tx");
    let mut prev_tx_digest: Option<String> = None;
    for g in 0..=head.generation {
        let tx_path = tx_dir.join(tx_filename(g));
        let bytes = match read_bounded_file(&tx_path, limits.max_record_bytes) {
            Ok(bytes) => bytes,
            Err(
                err @ (StoreError::InsecurePermissions { .. }
                | StoreError::DisallowedFileType { .. }),
            ) => return Err(err),
            Err(_) => {
                violations.insert(IntegrityViolation::TransactionChainBroken {
                    generation: g,
                    detail: format!(
                        "missing or unreadable transaction record {}",
                        tx_path.display()
                    ),
                });
                return Ok(());
            }
        };
        let Ok((tx, digest)) = decode_envelope::<TxPayload>(&tx_path, &bytes, STORE_TX_DOMAIN)
        else {
            violations.insert(IntegrityViolation::TransactionChainBroken {
                generation: g,
                detail: "transaction envelope corrupted or digest invalid".to_owned(),
            });
            return Ok(());
        };
        if tx.generation != g || tx.store_id != head.store_id {
            violations.insert(IntegrityViolation::TransactionChainBroken {
                generation: g,
                detail: "transaction generation or store_id mismatch".to_owned(),
            });
            return Ok(());
        }
        if g == 0 {
            if tx.prev_generation.is_some() || tx.prev_tx_digest.is_some() {
                violations.insert(IntegrityViolation::TransactionChainBroken {
                    generation: 0,
                    detail: "genesis transaction must have no predecessor".to_owned(),
                });
                return Ok(());
            }
        } else if tx.prev_generation != Some(g.saturating_sub(1))
            || tx.prev_tx_digest != prev_tx_digest
        {
            violations.insert(IntegrityViolation::TransactionChainBroken {
                generation: g,
                detail: "transaction predecessor link mismatch".to_owned(),
            });
            return Ok(());
        }
        if g == head.generation && digest != head.tx_digest {
            violations.insert(IntegrityViolation::TransactionChainBroken {
                generation: g,
                detail: "HEAD txDigest disagreed with sealed transaction digest".to_owned(),
            });
            return Ok(());
        }
        prev_tx_digest = Some(digest);
    }
    Ok(())
}

fn detect_trailing_files(root: &Path, committed_gen: u64) -> Result<Vec<String>, StoreError> {
    let mut trailing = Vec::new();
    for (subdir, suffix) in [("tx", ".tx"), ("state", ".state")] {
        for name in list_sorted_filenames(&root.join(subdir))? {
            if let Some(gen_num) = parse_generation_filename(&name, suffix)
                && gen_num > committed_gen
            {
                trailing.push(format!("{subdir}/{name}"));
            }
        }
    }
    Ok(trailing)
}

fn detect_unreferenced_blobs(
    root: &Path,
    state: &DecodedStoreState,
) -> Result<Vec<String>, StoreError> {
    let referenced: BTreeSet<String> = state
        .delivery_intents
        .values()
        .map(|i| format!("{}.blob", i.final_byte_digest()))
        .collect();
    let mut unreferenced = Vec::new();
    for name in list_sorted_filenames(&root.join("blobs"))? {
        if !referenced.contains(&name) {
            unreferenced.push(format!("blobs/{name}"));
        }
    }
    Ok(unreferenced)
}

fn parse_generation_filename(name: &str, suffix: &str) -> Option<u64> {
    let inner = name.strip_prefix("gen-")?.strip_suffix(suffix)?;
    inner.parse::<u64>().ok()
}

fn genesis_head_digest(domain_id: &str) -> Result<String, StoreError> {
    let val = json!({
        "domainId": domain_id,
        "sequence": 0,
        "kind": "genesis",
    });
    Ok(domain_digest_hex(DOMAIN_HEAD_DOMAIN, &val)?)
}

fn chain_head_digest(
    domain_id: &str,
    prev_head_digest: &str,
    sequence: u64,
    exposure_digest: &str,
) -> Result<String, StoreError> {
    let val = json!({
        "domainId": domain_id,
        "prevHeadDigest": prev_head_digest,
        "sequence": sequence,
        "exposureDigest": exposure_digest,
    });
    Ok(domain_digest_hex(DOMAIN_HEAD_DOMAIN, &val)?)
}
