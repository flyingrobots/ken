//! Tamper-evident release checklist (`ken.release-checklist/v1`) and independent
//! capability-matrix enablement gate (`RFC 12` §5–§6, `DC06`, `DC08`, `EF10`, `Z03`).
//!
//! Guarantees:
//! - Every new [`CapabilityProfile`] defaults to disabled (`enabled = false`).
//! - Keeping an incomplete capability disabled yields a safe intermediate state without
//!   disturbing legacy v1 (`G6`) verification.
//! - Attempting to enable ANY capability with a missing prerequisite, missing/failing/skipped
//!   probe run, missing/skipped/ignored/leaking negative control, version-pin mismatch,
//!   tampered checklist index, missing ratified ADR, or missing owner signoff fails the
//!   release rehearsal closed.

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::{decode_strict_json, domain_digest_hex};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::bundle::BUNDLE_FORMAT_VERSION;

use super::catalog::{
    CapabilityProfile, EvidenceProbeId, LegacyV1ReceiptAnchor, NegativeControlProof,
    NegativeControlVerdict, ProbeVerdict, RELEASE_CHECKLIST_DOMAIN, RELEASE_CHECKLIST_VERSION,
    ROLLOUT_REHEARSAL_REPORT_DOMAIN, RatifiedAdrId, RetainedProbeRun, VersionPin, is_sha256_hex,
};

/// Errors produced while sealing or verifying a [`ReleaseChecklist`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChecklistError {
    /// Wire checklist version did not match `ken.release-checklist/v1`.
    #[error("invalid release checklist version: {found}")]
    InvalidVersion {
        /// Observed wire version string.
        found: String,
    },
    /// Candidate digest was malformed or did not match the expected candidate identity.
    #[error("candidate digest mismatch: expected {expected}, found {found}")]
    CandidateDigestMismatch {
        /// Expected lowercase 64-hex SHA-256 candidate digest.
        expected: String,
        /// Observed candidate digest.
        found: String,
    },
    /// Legacy v1 (`G6`) receipt anchor was missing or did not bind `ken.investigation-bundle/v1`.
    #[error("invalid legacy v1 anchor: {detail}")]
    InvalidLegacyV1Anchor {
        /// Actionable validation failure detail.
        detail: String,
    },
    /// Stored `checklist_index_digest` disagreed with the canonical G0 digest over semantic fields.
    #[error("tampered checklist index digest: expected {expected}, found {found}")]
    TamperedChecklistIndex {
        /// Recomputed canonical SHA-256 hex digest.
        expected: String,
        /// Stored digest in the checklist.
        found: String,
    },
    /// A version pin entry failed structural validation (key mismatch or blank field).
    #[error("invalid version pin {component:?}: {detail}")]
    InvalidVersionPin {
        /// Map key of the offending version pin entry.
        component: String,
        /// Actionable validation failure detail.
        detail: String,
    },
    /// Strict JSON decoding or wire schema deserialization failed.
    #[error("invalid rollout json: {detail}")]
    InvalidJson {
        /// Underlying decode or schema validation failure detail.
        detail: String,
    },
    /// Canonical JCS framing failed.
    #[error("canonical checklist framing failed: {detail}")]
    CanonicalFramingFailed {
        /// Underlying framing error summary.
        detail: String,
    },
}

/// Requested rollout posture for a single [`CapabilityProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityProfileRequest {
    /// Capability profile being configured.
    pub profile: CapabilityProfile,
    /// Opt-in enablement switch; defaults to `false` (no default production enablement).
    pub enabled: bool,
    /// Explicit release/data-owner signoff reference required whenever `enabled == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signoff_ref: Option<String>,
}

impl CapabilityProfileRequest {
    /// Constructs a safe default disabled request (`enabled = false`).
    #[must_use]
    pub const fn disabled(profile: CapabilityProfile) -> Self {
        Self {
            profile,
            enabled: false,
            owner_signoff_ref: None,
        }
    }

    /// Constructs an explicit opt-in enablement request with an owner signoff reference.
    #[must_use]
    pub fn opt_in(profile: CapabilityProfile, owner_signoff_ref: impl Into<String>) -> Self {
        Self {
            profile,
            enabled: true,
            owner_signoff_ref: Some(owner_signoff_ref.into()),
        }
    }
}

/// Complete rollout profile specifying which capabilities are requested enabled or disabled.
///
/// Defaults to [`Self::all_disabled`]: every new capability stays off unless explicitly
/// opted in with owner signoff and complete verified evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseRolloutProfile {
    /// Per-capability rollout requests keyed by [`CapabilityProfile`].
    pub profiles: BTreeMap<CapabilityProfile, CapabilityProfileRequest>,
}

impl ReleaseRolloutProfile {
    /// Strictly decodes a [`ReleaseRolloutProfile`] from a JSON string.
    ///
    /// Uses [`ken_canon::decode_strict_json`] to reject duplicate JSON object keys,
    /// invalid UTF-8, NUL characters, and unsafe integers before deserializing with
    /// `deny_unknown_fields`.
    ///
    /// # Errors
    ///
    /// Returns [`ChecklistError::InvalidJson`] if strict JSON decoding or schema
    /// deserialization fails.
    pub fn from_json_str(raw: &str) -> Result<Self, ChecklistError> {
        let value =
            decode_strict_json(raw.as_bytes()).map_err(|err| ChecklistError::InvalidJson {
                detail: err.to_string(),
            })?;
        serde_json::from_value(value).map_err(|err| ChecklistError::InvalidJson {
            detail: err.to_string(),
        })
    }

    /// Safe default rollout posture keeping every new capability profile disabled.
    #[must_use]
    pub fn all_disabled() -> Self {
        let profiles = CapabilityProfile::ALL
            .into_iter()
            .map(|profile| (profile, CapabilityProfileRequest::disabled(profile)))
            .collect();
        Self { profiles }
    }

    /// Updates the rollout request for a single capability profile.
    pub fn set_profile(&mut self, request: CapabilityProfileRequest) {
        self.profiles.insert(request.profile, request);
    }

    /// Returns `true` iff `profile` is explicitly requested enabled.
    #[must_use]
    pub fn is_requested_enabled(&self, profile: CapabilityProfile) -> bool {
        self.profiles
            .get(&profile)
            .is_some_and(|request| request.enabled)
    }

    /// Returns the owner signoff reference configured for `profile`, if any.
    #[must_use]
    pub fn owner_signoff_ref(&self, profile: CapabilityProfile) -> Option<&str> {
        self.profiles
            .get(&profile)
            .and_then(|request| request.owner_signoff_ref.as_deref())
    }
}

impl Default for ReleaseRolloutProfile {
    fn default() -> Self {
        Self::all_disabled()
    }
}

/// Concrete reason why a capability gate stayed closed or refused enablement (`Z03`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GateBlockReason {
    /// Checklist integrity, version, candidate digest, or legacy v1 anchor check failed.
    ChecklistIntegrityFailed {
        /// Diagnostic failure summary.
        detail: String,
    },
    /// Required ratified ADR was absent from the checklist.
    MissingRatifiedAdr {
        /// Missing architectural decision record.
        adr: RatifiedAdrId,
    },
    /// Required component version pin was absent or mismatched expected pinned version.
    VersionPinMismatch {
        /// Component key.
        component: String,
        /// Expected schema version and tag.
        expected: String,
        /// Observed schema version and tag (or `"missing"`).
        found: String,
    },
    /// Required prerequisite capability profile did not satisfy its own gate.
    PrerequisiteCapabilityClosed {
        /// Closed prerequisite profile.
        prerequisite: CapabilityProfile,
    },
    /// Required evidence probe run was absent from the checklist.
    MissingRequiredProbe {
        /// Missing required probe identifier.
        probe: EvidenceProbeId,
    },
    /// Required evidence probe run did not pass cleanly on matching candidate identity.
    ProbeRunNotVerified {
        /// Affected probe identifier.
        probe: EvidenceProbeId,
        /// Specific verification failure detail.
        detail: String,
    },
    /// Probe run omitted independent negative controls entirely.
    MissingNegativeControl {
        /// Probe lacking negative-control proofs.
        probe: EvidenceProbeId,
    },
    /// An independent negative control was skipped, ignored, missing, failed to deny, or leaked bytes.
    NegativeControlNotVerified {
        /// Affected probe identifier.
        probe: EvidenceProbeId,
        /// Negative-control identifier.
        control_id: String,
        /// Specific verification failure detail.
        detail: String,
    },
    /// Capability enablement was requested without an explicit owner signoff reference.
    MissingOwnerSignoff {
        /// Capability profile missing release/data-owner signoff.
        profile: CapabilityProfile,
    },
    /// Rollout profile entry declared a `profile` field disagreeing with its map key.
    RolloutProfileKeyMismatch {
        /// Map key under `profiles`.
        map_key: CapabilityProfile,
        /// Declared `profile` field inside the request value.
        declared_profile: CapabilityProfile,
    },
}

/// Resulting status for one [`CapabilityProfile`] in a rollout rehearsal evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityGateStatus {
    /// Capability stayed disabled (`enabled = false`) even though all evidence gates passed.
    DisabledReady,
    /// Capability stayed safely disabled (`enabled = false`) because required evidence is incomplete.
    DisabledIncomplete,
    /// Capability passed every evidence, negative-control, pin, and owner-signoff gate and enabled.
    EnabledVerified,
    /// Capability enablement was requested (`enabled = true`) but blocked by one or more gate failures.
    BlockedEnablement,
}

/// Per-capability evaluation record inside [`RolloutGateEvaluation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityEvaluation {
    /// Evaluated capability profile.
    pub profile: CapabilityProfile,
    /// Whether enablement was requested by the rollout profile.
    pub requested_enabled: bool,
    /// Whether all evidence, negative-control, version-pin, and prerequisite gates passed.
    pub evidence_eligible: bool,
    /// Resulting gate status.
    pub status: CapabilityGateStatus,
    /// Ordered list of all blocking reasons (empty iff fully eligible and, if enabled, signed off).
    pub block_reasons: Vec<GateBlockReason>,
}

/// Overall verdict of a [`ReleaseChecklist::evaluate_rollout`] rehearsal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutRehearsalVerdict {
    /// All requested enabled capabilities satisfied every gate; disabled capabilities stayed off.
    Passed,
    /// Checklist integrity failed or at least one requested enablement failed its gates.
    Blocked,
}

/// Complete auditable evaluation result of a rollout rehearsal (`Z03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RolloutGateEvaluation {
    /// Overall rehearsal verdict (`Passed` or `Blocked`).
    pub overall_verdict: RolloutRehearsalVerdict,
    /// Candidate digest checked against the checklist.
    pub candidate_digest: String,
    /// Checklist index digest evaluated.
    pub checklist_index_digest: String,
    /// Whether the legacy v1 (`G6`) receipt anchor remained valid and preserved.
    pub legacy_v1_preserved: bool,
    /// Capabilities that were requested enabled AND passed every gate.
    pub enabled_capabilities: BTreeSet<CapabilityProfile>,
    /// Requested enablements that failed one or more gates, with exact block reasons.
    pub blocked_enablement_requests: BTreeMap<CapabilityProfile, Vec<GateBlockReason>>,
    /// Complete per-capability status matrix across all seven capability profiles.
    pub capability_statuses: BTreeMap<CapabilityProfile, CapabilityEvaluation>,
}

impl RolloutGateEvaluation {
    /// Computes the canonical G0 SHA-256 hex digest of this evaluation record.
    ///
    /// # Errors
    ///
    /// Returns [`ChecklistError::CanonicalFramingFailed`] if canonical JCS serialization fails.
    pub fn canonical_digest(&self) -> Result<String, ChecklistError> {
        let value =
            serde_json::to_value(self).map_err(|err| ChecklistError::CanonicalFramingFailed {
                detail: err.to_string(),
            })?;
        domain_digest_hex(ROLLOUT_REHEARSAL_REPORT_DOMAIN, &value).map_err(|err| {
            ChecklistError::CanonicalFramingFailed {
                detail: err.to_string(),
            }
        })
    }
}

/// Tamper-evident release checklist (`ken.release-checklist/v1`) binding candidate identity,
/// legacy v1 receipt preservation, ratified ADRs, pinned schema versions, retained probe runs,
/// and independently checked negative controls (`Z03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseChecklist {
    /// Wire checklist version (must equal [`RELEASE_CHECKLIST_VERSION`]).
    pub version: String,
    /// Canonical G0 SHA-256 hex digest over all semantic checklist fields.
    pub checklist_index_digest: String,
    /// Lowercase 64-hex SHA-256 candidate identity digest bound across all probes.
    pub candidate_digest: String,
    /// Preserved historical v1 (`G6`) receipt anchor.
    pub legacy_v1_anchor: LegacyV1ReceiptAnchor,
    /// Ratified architectural decisions present in this release candidate.
    pub ratified_adrs: BTreeSet<RatifiedAdrId>,
    /// Pinned wire schema versions keyed by component name.
    pub version_pins: BTreeMap<String, VersionPin>,
    /// Retained proof runs keyed by [`EvidenceProbeId`].
    pub probe_runs: BTreeMap<EvidenceProbeId, RetainedProbeRun>,
}

impl ReleaseChecklist {
    /// Strictly decodes a [`ReleaseChecklist`] from a JSON string.
    ///
    /// Uses [`ken_canon::decode_strict_json`] to reject duplicate JSON object keys,
    /// invalid UTF-8, NUL characters, and unsafe integers before deserializing with
    /// `deny_unknown_fields`.
    ///
    /// # Errors
    ///
    /// Returns [`ChecklistError::InvalidJson`] if strict JSON decoding or schema
    /// deserialization fails.
    pub fn from_json_str(raw: &str) -> Result<Self, ChecklistError> {
        let value =
            decode_strict_json(raw.as_bytes()).map_err(|err| ChecklistError::InvalidJson {
                detail: err.to_string(),
            })?;
        serde_json::from_value(value).map_err(|err| ChecklistError::InvalidJson {
            detail: err.to_string(),
        })
    }

    /// Seals a new [`ReleaseChecklist`] by computing its canonical `checklist_index_digest`.
    ///
    /// `seal` permits sealing partial checklists for disabled-rollout staging or negative
    /// boundary rehearsals; [`Self::evaluate_rollout`] enforces every capability's full gates.
    ///
    /// # Errors
    ///
    /// Returns [`ChecklistError`] if canonical JCS framing fails.
    pub fn seal(
        candidate_digest: String,
        legacy_v1_anchor: LegacyV1ReceiptAnchor,
        ratified_adrs: BTreeSet<RatifiedAdrId>,
        version_pins: BTreeMap<String, VersionPin>,
        probe_runs: BTreeMap<EvidenceProbeId, RetainedProbeRun>,
    ) -> Result<Self, ChecklistError> {
        let mut checklist = Self {
            version: RELEASE_CHECKLIST_VERSION.to_owned(),
            checklist_index_digest: String::new(),
            candidate_digest,
            legacy_v1_anchor,
            ratified_adrs,
            version_pins,
            probe_runs,
        };
        checklist.checklist_index_digest = checklist.compute_index_digest()?;
        Ok(checklist)
    }

    /// Recomputes the canonical G0 SHA-256 `checklist_index_digest` over all semantic fields.
    ///
    /// # Errors
    ///
    /// Returns [`ChecklistError::CanonicalFramingFailed`] if JCS framing fails.
    pub fn compute_index_digest(&self) -> Result<String, ChecklistError> {
        let payload = json!({
            "version": self.version,
            "candidateDigest": self.candidate_digest,
            "legacyV1Anchor": self.legacy_v1_anchor,
            "ratifiedAdrs": self.ratified_adrs,
            "versionPins": self.version_pins,
            "probeRuns": self.probe_runs,
        });
        domain_digest_hex(RELEASE_CHECKLIST_DOMAIN, &payload).map_err(|err| {
            ChecklistError::CanonicalFramingFailed {
                detail: err.to_string(),
            }
        })
    }

    /// Verifies structural integrity, candidate binding, legacy v1 anchor validity, and
    /// canonical tamper-evidence of this checklist.
    ///
    /// # Errors
    ///
    /// Returns a specific [`ChecklistError`] variant if any structural or digest check fails.
    pub fn verify_integrity(&self, expected_candidate_digest: &str) -> Result<(), ChecklistError> {
        if self.version != RELEASE_CHECKLIST_VERSION {
            return Err(ChecklistError::InvalidVersion {
                found: self.version.clone(),
            });
        }
        if !is_sha256_hex(expected_candidate_digest)
            || self.candidate_digest != expected_candidate_digest
        {
            return Err(ChecklistError::CandidateDigestMismatch {
                expected: expected_candidate_digest.to_owned(),
                found: self.candidate_digest.clone(),
            });
        }
        verify_legacy_anchor(&self.legacy_v1_anchor)?;
        verify_version_pins(&self.version_pins)?;
        let expected_index = self.compute_index_digest()?;
        if self.checklist_index_digest != expected_index {
            return Err(ChecklistError::TamperedChecklistIndex {
                expected: expected_index,
                found: self.checklist_index_digest.clone(),
            });
        }
        Ok(())
    }

    /// Evaluates whether a single [`CapabilityProfile`] satisfies every required ADR,
    /// version pin, prerequisite capability, retained probe run, and independent negative control.
    #[must_use]
    pub fn evaluate_capability_reasons(
        &self,
        profile: CapabilityProfile,
        expected_candidate_digest: &str,
        expected_pins: &BTreeMap<String, VersionPin>,
    ) -> Vec<GateBlockReason> {
        if let Err(err) = self.verify_integrity(expected_candidate_digest) {
            return vec![GateBlockReason::ChecklistIntegrityFailed {
                detail: err.to_string(),
            }];
        }
        self.evaluate_capability_reasons_verified(profile, expected_candidate_digest, expected_pins)
    }

    fn evaluate_capability_reasons_verified(
        &self,
        profile: CapabilityProfile,
        expected_candidate_digest: &str,
        expected_pins: &BTreeMap<String, VersionPin>,
    ) -> Vec<GateBlockReason> {
        let mut reasons = Vec::new();
        check_adrs_and_pins(self, profile, expected_pins, &mut reasons);

        for &prereq in profile.prerequisite_profiles() {
            let prereq_reasons = self.evaluate_capability_reasons_verified(
                prereq,
                expected_candidate_digest,
                expected_pins,
            );
            if !prereq_reasons.is_empty() {
                reasons.push(GateBlockReason::PrerequisiteCapabilityClosed {
                    prerequisite: prereq,
                });
            }
        }

        for probe in profile.effective_required_probes() {
            check_probe_run(
                self,
                probe,
                expected_candidate_digest,
                expected_pins,
                &mut reasons,
            );
        }

        reasons.sort();
        reasons.dedup();
        reasons
    }

    /// Evaluates a full [`ReleaseRolloutProfile`] against this checklist, keeping unverified
    /// capabilities closed and failing closed if any requested enablement lacks prerequisites.
    #[must_use]
    pub fn evaluate_rollout(
        &self,
        requested: &ReleaseRolloutProfile,
        expected_candidate_digest: &str,
        expected_pins: &BTreeMap<String, VersionPin>,
    ) -> RolloutGateEvaluation {
        let integrity_result = self.verify_integrity(expected_candidate_digest);
        let integrity_ok = integrity_result.is_ok();
        let legacy_v1_preserved = verify_legacy_anchor(&self.legacy_v1_anchor).is_ok();
        let profile_key_mismatches = collect_profile_key_mismatches(requested);
        let rollout_profile_ok = profile_key_mismatches.is_empty();

        let mut capability_statuses = BTreeMap::new();
        let mut enabled_capabilities = BTreeSet::new();
        let mut blocked_enablement_requests = BTreeMap::new();

        for profile in CapabilityProfile::ALL {
            let requested_enabled = requested.is_requested_enabled(profile);
            let mut reasons = match &integrity_result {
                Ok(()) => self.evaluate_capability_reasons_verified(
                    profile,
                    expected_candidate_digest,
                    expected_pins,
                ),
                Err(err) => vec![GateBlockReason::ChecklistIntegrityFailed {
                    detail: err.to_string(),
                }],
            };
            let evidence_eligible = reasons.is_empty();

            for &(map_key, declared_profile) in &profile_key_mismatches {
                reasons.push(GateBlockReason::RolloutProfileKeyMismatch {
                    map_key,
                    declared_profile,
                });
            }

            if requested_enabled {
                let signoff_missing = requested
                    .owner_signoff_ref(profile)
                    .is_none_or(|signoff| signoff.trim().is_empty());
                if signoff_missing {
                    reasons.push(GateBlockReason::MissingOwnerSignoff { profile });
                }
                for &prereq in profile.prerequisite_profiles() {
                    if !enabled_capabilities.contains(&prereq) {
                        reasons.push(GateBlockReason::PrerequisiteCapabilityClosed {
                            prerequisite: prereq,
                        });
                    }
                }
            }

            if !rollout_profile_ok || requested_enabled {
                reasons.sort();
                reasons.dedup();
            }

            let status = if requested_enabled {
                if reasons.is_empty() {
                    enabled_capabilities.insert(profile);
                    CapabilityGateStatus::EnabledVerified
                } else {
                    blocked_enablement_requests.insert(profile, reasons.clone());
                    CapabilityGateStatus::BlockedEnablement
                }
            } else if evidence_eligible {
                CapabilityGateStatus::DisabledReady
            } else {
                CapabilityGateStatus::DisabledIncomplete
            };

            capability_statuses.insert(
                profile,
                CapabilityEvaluation {
                    profile,
                    requested_enabled,
                    evidence_eligible,
                    status,
                    block_reasons: reasons,
                },
            );
        }

        let overall_verdict = if integrity_ok
            && rollout_profile_ok
            && legacy_v1_preserved
            && blocked_enablement_requests.is_empty()
        {
            RolloutRehearsalVerdict::Passed
        } else {
            RolloutRehearsalVerdict::Blocked
        };

        RolloutGateEvaluation {
            overall_verdict,
            candidate_digest: expected_candidate_digest.to_owned(),
            checklist_index_digest: self.checklist_index_digest.clone(),
            legacy_v1_preserved,
            enabled_capabilities,
            blocked_enablement_requests,
            capability_statuses,
        }
    }
}

fn collect_profile_key_mismatches(
    requested: &ReleaseRolloutProfile,
) -> Vec<(CapabilityProfile, CapabilityProfile)> {
    requested
        .profiles
        .iter()
        .filter(|&(&map_key, request)| request.profile != map_key)
        .map(|(&map_key, request)| (map_key, request.profile))
        .collect()
}

fn verify_version_pins(version_pins: &BTreeMap<String, VersionPin>) -> Result<(), ChecklistError> {
    for (key, pin) in version_pins {
        if key.trim().is_empty() {
            return Err(ChecklistError::InvalidVersionPin {
                component: key.clone(),
                detail: "version pin map key must be non-empty".to_owned(),
            });
        }
        if pin.component != *key {
            return Err(ChecklistError::InvalidVersionPin {
                component: key.clone(),
                detail: format!(
                    "version pin component mismatch: map key {key:?}, declared {:?}",
                    pin.component
                ),
            });
        }
        if pin.schema_version.trim().is_empty() {
            return Err(ChecklistError::InvalidVersionPin {
                component: key.clone(),
                detail: "version pin schemaVersion must be non-empty".to_owned(),
            });
        }
        if pin.expected_digest_or_tag.trim().is_empty() {
            return Err(ChecklistError::InvalidVersionPin {
                component: key.clone(),
                detail: "version pin expectedDigestOrTag must be non-empty".to_owned(),
            });
        }
    }
    Ok(())
}

fn verify_legacy_anchor(anchor: &LegacyV1ReceiptAnchor) -> Result<(), ChecklistError> {
    if anchor.receipt_doc_path.trim().is_empty() {
        return Err(ChecklistError::InvalidLegacyV1Anchor {
            detail: "legacy v1 receiptDocPath must be non-empty".to_owned(),
        });
    }
    if anchor.bundle_format_version != BUNDLE_FORMAT_VERSION {
        return Err(ChecklistError::InvalidLegacyV1Anchor {
            detail: format!(
                "expected legacy bundle format {BUNDLE_FORMAT_VERSION}, found {}",
                anchor.bundle_format_version
            ),
        });
    }
    if !is_sha256_hex(&anchor.manifest_digest) {
        return Err(ChecklistError::InvalidLegacyV1Anchor {
            detail: "legacy v1 manifestDigest must be lowercase 64-hex SHA-256".to_owned(),
        });
    }
    Ok(())
}

fn check_adrs_and_pins(
    checklist: &ReleaseChecklist,
    profile: CapabilityProfile,
    expected_pins: &BTreeMap<String, VersionPin>,
    reasons: &mut Vec<GateBlockReason>,
) {
    for &adr in profile.required_adrs() {
        if !checklist.ratified_adrs.contains(&adr) {
            reasons.push(GateBlockReason::MissingRatifiedAdr { adr });
        }
    }
    for &component in profile.required_version_pin_keys() {
        let Some(expected) = expected_pins.get(component) else {
            reasons.push(GateBlockReason::VersionPinMismatch {
                component: component.to_owned(),
                expected: "defined canonical pin".to_owned(),
                found: "missing from expected pin table".to_owned(),
            });
            continue;
        };
        match checklist.version_pins.get(component) {
            Some(actual) if actual == expected => {}
            Some(actual) => reasons.push(GateBlockReason::VersionPinMismatch {
                component: component.to_owned(),
                expected: format!(
                    "{}@{}",
                    expected.schema_version, expected.expected_digest_or_tag
                ),
                found: format!(
                    "{}@{}",
                    actual.schema_version, actual.expected_digest_or_tag
                ),
            }),
            None => reasons.push(GateBlockReason::VersionPinMismatch {
                component: component.to_owned(),
                expected: format!(
                    "{}@{}",
                    expected.schema_version, expected.expected_digest_or_tag
                ),
                found: "missing".to_owned(),
            }),
        }
    }
}

fn check_probe_run(
    checklist: &ReleaseChecklist,
    probe: EvidenceProbeId,
    expected_candidate_digest: &str,
    expected_pins: &BTreeMap<String, VersionPin>,
    reasons: &mut Vec<GateBlockReason>,
) {
    let Some(run) = checklist.probe_runs.get(&probe) else {
        reasons.push(GateBlockReason::MissingRequiredProbe { probe });
        return;
    };
    if run.probe != probe {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: format!("probe record key mismatch: found {}", run.probe.as_str()),
        });
    }
    if run.verdict != ProbeVerdict::Pass {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: format!("probe verdict must be pass, found {:?}", run.verdict),
        });
    }
    if run.candidate_digest != expected_candidate_digest {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: "probe candidate digest does not match checklist candidate".to_owned(),
        });
    }
    if run.contract_suite.trim().is_empty()
        || run.fixture_paths.is_empty()
        || run.fixture_paths.iter().any(|path| path.trim().is_empty())
    {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: "probe run must name non-empty contractSuite and non-empty fixturePaths"
                .to_owned(),
        });
    }
    if run.summary.trim().is_empty() {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: "probe run summary must be non-empty".to_owned(),
        });
    }
    if run.cases_executed == 0
        || run.cases_skipped > 0
        || run.cases_ignored > 0
        || run.cases_failed > 0
    {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: format!(
                "invalid case counts: executed={}, skipped={}, ignored={}, failed={}",
                run.cases_executed, run.cases_skipped, run.cases_ignored, run.cases_failed
            ),
        });
    }
    if !is_sha256_hex(&run.proof_digest) {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: "probe proofDigest must be lowercase 64-hex SHA-256".to_owned(),
        });
    }
    check_probe_version_pins(probe, run, expected_pins, reasons);
    if run.negative_controls.is_empty() {
        reasons.push(GateBlockReason::MissingNegativeControl { probe });
    } else {
        let mut seen_control_ids = BTreeSet::new();
        for control in &run.negative_controls {
            let trimmed_id = control.control_id.trim();
            if !trimmed_id.is_empty() && !seen_control_ids.insert(trimmed_id) {
                reasons.push(GateBlockReason::NegativeControlNotVerified {
                    probe,
                    control_id: control.control_id.clone(),
                    detail: format!("duplicate negative control id {:?}", control.control_id),
                });
            }
            check_negative_control(probe, control, reasons);
        }
    }
}

fn check_probe_version_pins(
    probe: EvidenceProbeId,
    run: &RetainedProbeRun,
    expected_pins: &BTreeMap<String, VersionPin>,
    reasons: &mut Vec<GateBlockReason>,
) {
    if run.version_pins.is_empty() {
        reasons.push(GateBlockReason::ProbeRunNotVerified {
            probe,
            detail: "probe run must declare at least one version pin".to_owned(),
        });
        return;
    }
    for &component in probe.required_version_pin_keys() {
        if !run.version_pins.contains_key(component) {
            reasons.push(GateBlockReason::ProbeRunNotVerified {
                probe,
                detail: format!("probe run omitted required version pin {component}"),
            });
        }
    }
    for (component, observed_version) in &run.version_pins {
        match expected_pins.get(component) {
            Some(expected) if expected.schema_version == *observed_version => {}
            Some(expected) => {
                reasons.push(GateBlockReason::VersionPinMismatch {
                    component: component.clone(),
                    expected: expected.schema_version.clone(),
                    found: observed_version.clone(),
                });
            }
            None => {
                reasons.push(GateBlockReason::VersionPinMismatch {
                    component: component.clone(),
                    expected: "known canonical pin".to_owned(),
                    found: observed_version.clone(),
                });
            }
        }
    }
}

fn check_negative_control(
    probe: EvidenceProbeId,
    control: &NegativeControlProof,
    reasons: &mut Vec<GateBlockReason>,
) {
    if control.control_id.trim().is_empty()
        || control.suite_name.trim().is_empty()
        || control.test_name.trim().is_empty()
    {
        reasons.push(GateBlockReason::NegativeControlNotVerified {
            probe,
            control_id: control.control_id.clone(),
            detail: "negative control must declare non-empty controlId, suiteName, and testName"
                .to_owned(),
        });
        return;
    }
    if control.verdict != NegativeControlVerdict::VerifiedDenial {
        reasons.push(GateBlockReason::NegativeControlNotVerified {
            probe,
            control_id: control.control_id.clone(),
            detail: format!(
                "negative control verdict must be verified_denial, found {:?}",
                control.verdict
            ),
        });
    }
    if control.refusal_cases_executed == 0 {
        reasons.push(GateBlockReason::NegativeControlNotVerified {
            probe,
            control_id: control.control_id.clone(),
            detail: "negative control executed zero refusal cases".to_owned(),
        });
    }
    if control.unexpected_allows > 0 {
        reasons.push(GateBlockReason::NegativeControlNotVerified {
            probe,
            control_id: control.control_id.clone(),
            detail: format!(
                "negative control observed {} unexpected allows",
                control.unexpected_allows
            ),
        });
    }
    if control.delivered_bytes_on_refusal > 0 {
        reasons.push(GateBlockReason::NegativeControlNotVerified {
            probe,
            control_id: control.control_id.clone(),
            detail: format!(
                "negative control delivered {} bytes on refusal (must be 0)",
                control.delivered_bytes_on_refusal
            ),
        });
    }
    if !is_sha256_hex(&control.proof_digest) {
        reasons.push(GateBlockReason::NegativeControlNotVerified {
            probe,
            control_id: control.control_id.clone(),
            detail: "negative control proofDigest must be lowercase 64-hex SHA-256".to_owned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publisher::rollout::catalog::default_canonical_version_pins;

    #[test]
    fn every_profile_defaults_disabled_and_pins_exist_in_canonical_table() {
        let pins = default_canonical_version_pins();
        for profile in CapabilityProfile::ALL {
            assert!(!profile.default_enabled());
            for key in profile.required_version_pin_keys() {
                assert!(
                    pins.contains_key(*key),
                    "missing canonical version pin {key:?} required by {}",
                    profile.as_str()
                );
            }
        }
        for probe in EvidenceProbeId::ALL {
            assert_eq!(EvidenceProbeId::parse(probe.as_str()), Some(probe));
            assert!(
                !probe.required_version_pin_keys().is_empty(),
                "probe {} must declare required version-pin keys",
                probe.as_str()
            );
            for key in probe.required_version_pin_keys() {
                assert!(
                    pins.contains_key(*key),
                    "missing canonical version pin {key:?} required by probe {}",
                    probe.as_str()
                );
            }
        }
    }

    #[test]
    fn capability_profile_all_is_topologically_ordered() {
        let mut seen = BTreeSet::new();
        for profile in CapabilityProfile::ALL {
            for &prereq in profile.prerequisite_profiles() {
                assert!(
                    seen.contains(&prereq),
                    "prerequisite {} must precede {} in CapabilityProfile::ALL",
                    prereq.as_str(),
                    profile.as_str()
                );
            }
            seen.insert(profile);
        }
    }

    #[test]
    fn invalid_legacy_v1_anchor_fails_integrity_check() {
        let bad_anchor = LegacyV1ReceiptAnchor {
            receipt_doc_path: "docs/topics/verification/g6-exam-receipt.md".to_owned(),
            bundle_format_version: "ken.investigation-bundle/v2".to_owned(),
            manifest_digest: "a".repeat(64),
        };
        let checklist = ReleaseChecklist::seal(
            "b".repeat(64),
            bad_anchor,
            RatifiedAdrId::ALL.into_iter().collect(),
            default_canonical_version_pins(),
            BTreeMap::new(),
        )
        .unwrap_or_else(|err| panic!("seal should compute digest: {err}"));

        assert!(matches!(
            checklist.verify_integrity(&"b".repeat(64)),
            Err(ChecklistError::InvalidLegacyV1Anchor { .. })
        ));
    }
}
