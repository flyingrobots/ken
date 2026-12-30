//! Issuer authentication and offline verification for `ken.join-match-witness/v1`
//! records (`RFC-11` §J04, building on `F05` pinned trust snapshots).

use std::collections::{BTreeMap, BTreeSet};

use ken_canon::domain_digest_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::containment::canonical_segment_rows_digest_hex;
use crate::evidence::limits::{EvidenceLimits, SortWorkBudget};
use crate::evidence::subject::{
    canonicalize_digest_set, validate_digest_hex, validate_identifier,
    validate_optional_digest_hex, validate_safe_u64,
};
use crate::evidence::{AuthorityKind, CompletenessKind, WitnessCheckResult};
use crate::ir::Layer;
use crate::join_coverage::error::JoinCoverageError;
use crate::join_coverage::record::{
    DEFAULT_MAX_DISTINCT_KEYS, JoinCoverageBudget, JoinKeyMultiplicity, JoinKeyTuple,
    JoinMatchCoverageMode, JoinMatchWitness, join_match_witness_digest_hex,
    validate_join_match_witness,
};
use crate::trust::{
    AdapterVerdict, AttestationContext, AttestationProof, AuthoritativeInventoryRecord,
    EvidenceVerifier, FreshnessPolicy, KeyStatus, OfflineTrustVerifier, ReconstructionContext,
    ReconstructionProof, TrustError, TrustSnapshot, TrustedAuthority, TrustedKey, UtcTimestamp,
    ValidityWindow, WindowStatus, WitnessGapReason, WitnessRejectionReason,
};

/// Digest domain for signed `ken.join-match-witness/v1` attestation payloads.
pub const JOIN_WITNESS_ATTESTATION_PAYLOAD_DOMAIN: &str = "ken.join-witness-attestation-payload/v1";

/// Digest domain for keyed authentication tags over join match attestations.
pub const JOIN_WITNESS_ATTESTATION_TAG_DOMAIN: &str = "ken.join-witness-attestation-tag/v1";

/// Digest domain for local reconstruction receipts over join match witnesses.
pub const JOIN_WITNESS_RECONSTRUCTION_DOMAIN: &str = "ken.join-witness-reconstruction/v1";

/// Local reconstruction proof accompanying a [`JoinMatchWitness`] with
/// [`AuthorityKind::Reconstructed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JoinMatchReconstructionProof {
    /// Lowercase 64-hex SHA-256 digest of the authoritative committed cut inventory.
    pub authoritative_inventory_digest: String,
    /// Canonical set of verified committed prefix digests (lowercase 64-hex).
    pub verified_prefix_digests: Vec<String>,
    /// Canonical set of resolved right-side bag content digests (lowercase 64-hex).
    pub resolved_right_digests: Vec<String>,
    /// Audience explicitly bound to this reconstruction.
    pub bound_audience: String,
    /// Lowercase 64-hex canonical receipt digest binding witness, inventory, coverage mode,
    /// right predicates, optional full right content/count, key multiplicities, prefixes,
    /// right bags, audience, and trust snapshot.
    pub reconstruction_receipt_digest: String,
}

/// Mutually exclusive proof payload accompanying a [`JoinMatchWitness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinMatchWitnessProof {
    /// No cryptographic attestation or local reconstruction proof was supplied.
    None,
    /// Cryptographic attestation produced by a pinned authority key.
    Attestation(AttestationProof),
    /// Local reconstruction proof verified against authoritative committed cut history.
    LocalReconstruction(JoinMatchReconstructionProof),
    /// Underlying committed history required for reconstruction is unavailable offline.
    HistoryUnavailable {
        /// Diagnostic detail explaining what history is missing.
        detail: String,
    },
}

/// Admission-validated context passed to [`JoinWitnessVerifier::verify_match_attestation`].
#[derive(Debug, Clone, Copy)]
pub struct JoinMatchAttestationContext<'a> {
    /// Canonicalized join match witness.
    pub witness: &'a JoinMatchWitness,
    /// Lowercase 64-hex canonical digest of `witness`.
    pub witness_digest: &'a str,
    /// Lowercase 64-hex canonical digest of the active pinned [`TrustSnapshot`].
    pub trust_snapshot_digest: &'a str,
    /// Active pinned key record authorized for `witness.authority_ref.issuer_id`.
    pub trusted_key: &'a TrustedKey,
    /// Expected audience verified by the admission layer.
    pub expected_audience: &'a str,
}

/// Admission-validated context passed to [`JoinWitnessVerifier::verify_match_reconstruction`].
#[derive(Debug, Clone, Copy)]
pub struct JoinMatchReconstructionContext<'a> {
    /// Canonicalized join match witness.
    pub witness: &'a JoinMatchWitness,
    /// Lowercase 64-hex canonical digest of `witness`.
    pub witness_digest: &'a str,
    /// Lowercase 64-hex canonical digest of the active pinned [`TrustSnapshot`].
    pub trust_snapshot_digest: &'a str,
    /// Expected audience verified by the admission layer.
    pub expected_audience: &'a str,
}

/// Port implemented by authentication and reconstruction adapters for [`JoinMatchWitness`].
pub trait JoinWitnessVerifier {
    /// Authenticates an [`AttestationProof`] over a [`JoinMatchWitness`] against `trusted_key`.
    fn verify_match_attestation(
        &self,
        ctx: &JoinMatchAttestationContext<'_>,
        proof: &AttestationProof,
    ) -> AdapterVerdict;

    /// Verifies a [`JoinMatchReconstructionProof`] against committed authoritative history.
    fn verify_match_reconstruction(
        &self,
        ctx: &JoinMatchReconstructionContext<'_>,
        proof: &JoinMatchReconstructionProof,
    ) -> AdapterVerdict;
}

/// Authoritative committed cut inventory record registered with [`OfflineJoinWitnessVerifier`]
/// for local reconstruction checks over join match witnesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinMatchInventoryRecord {
    /// Lowercase 64-hex SHA-256 digest of the authoritative cut inventory.
    pub inventory_digest: String,
    /// Provider kind bound by this inventory.
    pub provider_kind: String,
    /// Provider namespace bound by this inventory.
    pub namespace: String,
    /// Lowercase 64-hex SHA-256 native cut digest bound by this inventory.
    pub native_cut_digest: String,
    /// Branch identifier bound by this inventory.
    pub branch_id: String,
    /// Right Silver relation covered by this inventory.
    pub right_relation: String,
    /// Coverage mode committed by this authoritative inventory.
    pub coverage_mode: JoinMatchCoverageMode,
    /// Canonical `ken.join-predicate-binding/v1` digest for right local operand filters.
    pub right_predicates_digest: String,
    /// Canonical `ken.segment-rows/v1` digest of the complete right relation
    /// (required iff [`JoinMatchCoverageMode::FullRightRelation`]).
    pub right_full_content_digest: Option<String>,
    /// Total row count of the complete right relation
    /// (required iff [`JoinMatchCoverageMode::FullRightRelation`]).
    pub right_total_row_count: Option<u64>,
    /// Canonical sorted authoritative per-key observed multiplicities covering every attested key.
    pub key_multiplicities: Vec<JoinKeyMultiplicity>,
    /// Canonical set of committed prefix digests.
    pub verified_prefix_digests: Vec<String>,
    /// Canonical set of resolved right-side bag digests.
    pub resolved_right_digests: Vec<String>,
}

#[derive(Clone)]
struct RegisteredMatchKey {
    algorithm: String,
    secret_hex: String,
    key_digest: String,
}

/// Deterministic offline verifier implementing BOTH [`EvidenceVerifier`] (for F05 left/right
/// `CoverageWitness` records) AND [`JoinWitnessVerifier`] (for `ken.join-match-witness/v1`).
#[derive(Default, Clone)]
pub struct OfflineJoinWitnessVerifier {
    inner: OfflineTrustVerifier,
    keys: BTreeMap<String, RegisteredMatchKey>,
    match_inventories: BTreeMap<(String, String, String, String), Vec<JoinMatchInventoryRecord>>,
}

impl std::fmt::Debug for OfflineJoinWitnessVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineJoinWitnessVerifier")
            .field("inner", &self.inner)
            .field("registered_key_ids", &self.keys.keys().collect::<Vec<_>>())
            .field("match_inventories", &self.match_inventories.len())
            .finish()
    }
}

impl OfflineJoinWitnessVerifier {
    /// Creates an empty offline join witness verifier.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers offline verification key material for `key_id` for both F05 coverage
    /// witnesses and `V03` join match witnesses, returning its `ken.trust-key/v1` commitment.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if any identifier or hex secret is invalid.
    pub fn register_key(
        &mut self,
        key_id: impl Into<String>,
        algorithm: impl Into<String>,
        secret_hex: impl Into<String>,
    ) -> Result<String, TrustError> {
        let key_id = key_id.into();
        let algorithm = algorithm.into();
        let secret_hex = secret_hex.into();
        let key_digest =
            self.inner
                .register_key(key_id.clone(), algorithm.clone(), secret_hex.clone())?;
        self.keys.insert(
            key_id,
            RegisteredMatchKey {
                algorithm,
                secret_hex,
                key_digest: key_digest.clone(),
            },
        );
        Ok(key_digest)
    }

    /// Registers an F05 authoritative cut inventory record for left/right relation witnesses.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if the inventory record is malformed.
    pub fn register_coverage_inventory(
        &mut self,
        record: AuthoritativeInventoryRecord,
    ) -> Result<(), TrustError> {
        self.inner.register_inventory(record)
    }

    /// Registers an authoritative committed cut inventory record for join match witnesses.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError`] if any identifier or digest in `record` is malformed.
    pub fn register_match_inventory(
        &mut self,
        record: JoinMatchInventoryRecord,
    ) -> Result<(), JoinCoverageError> {
        let limits = &EvidenceLimits::DEFAULT;
        let mut budget = SortWorkBudget::new(limits.max_sort_work);
        validate_digest_hex(&record.inventory_digest, "matchInventory.inventoryDigest")?;
        validate_identifier(&record.provider_kind, "matchInventory.providerKind", limits)?;
        validate_identifier(&record.namespace, "matchInventory.namespace", limits)?;
        validate_digest_hex(&record.native_cut_digest, "matchInventory.nativeCutDigest")?;
        validate_identifier(&record.branch_id, "matchInventory.branchId", limits)?;
        validate_identifier(
            &record.right_relation,
            "matchInventory.rightRelation",
            limits,
        )?;
        validate_digest_hex(
            &record.right_predicates_digest,
            "matchInventory.rightPredicatesDigest",
        )?;
        validate_optional_digest_hex(
            record.right_full_content_digest.as_deref(),
            "matchInventory.rightFullContentDigest",
        )?;
        if let Some(count) = record.right_total_row_count {
            validate_safe_u64(count, "matchInventory.rightTotalRowCount")?;
        }
        let key_multiplicities = canonicalize_inventory_multiplicities(&record.key_multiplicities)?;
        validate_inventory_coverage_mode(
            record.coverage_mode,
            record.right_full_content_digest.as_deref(),
            record.right_total_row_count,
            &key_multiplicities,
        )?;
        let verified_prefix_digests = canonicalize_digest_set(
            &record.verified_prefix_digests,
            "prefixDigest",
            "matchInventory.verifiedPrefixDigests",
            true,
            limits.max_segments,
            &mut budget,
        )?;
        let resolved_right_digests = canonicalize_digest_set(
            &record.resolved_right_digests,
            "rightBagDigest",
            "matchInventory.resolvedRightDigests",
            false,
            limits.max_segments,
            &mut budget,
        )?;
        let expected_right_digests = expected_right_digests_for_parts(
            record.coverage_mode,
            record.right_full_content_digest.as_deref(),
            &key_multiplicities,
        )
        .map_err(|msg| JoinCoverageError::InvalidShape(msg.to_owned()))?;
        if resolved_right_digests != expected_right_digests {
            return Err(JoinCoverageError::InvalidShape(
                "matchInventory.resolvedRightDigests disagrees with committed coverageMode, rightFullContentDigest, and keyMultiplicities"
                    .to_owned(),
            ));
        }

        let key = (
            record.provider_kind.clone(),
            record.namespace.clone(),
            record.native_cut_digest.clone(),
            record.branch_id.clone(),
        );
        let normalized = JoinMatchInventoryRecord {
            key_multiplicities,
            verified_prefix_digests,
            resolved_right_digests,
            ..record
        };
        let entries = self.match_inventories.entry(key).or_default();
        if !entries.contains(&normalized) {
            entries.push(normalized);
        }
        Ok(())
    }

    /// Produces a deterministic offline [`AttestationProof`] binding `witness`,
    /// `trust_snapshot_digest`, and `audience` under `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError`] if `witness` or any signing parameter is invalid.
    pub fn sign_match_attestation(
        witness: &JoinMatchWitness,
        trust_snapshot_digest: &str,
        audience: &str,
        key_id: &str,
        algorithm: &str,
        secret_hex: &str,
        budget: &JoinCoverageBudget,
    ) -> Result<AttestationProof, JoinCoverageError> {
        let witness_digest = join_match_witness_digest_hex(witness, budget)?;
        validate_digest_hex(trust_snapshot_digest, "trustSnapshotDigest")?;
        validate_identifier(audience, "audience", &EvidenceLimits::DEFAULT)?;
        let key_digest = OfflineTrustVerifier::compute_key_digest(key_id, algorithm, secret_hex)?;
        let payload_digest = match_attestation_payload_digest(
            &witness_digest,
            trust_snapshot_digest,
            &witness.authority_ref.issuer_id,
            &witness.authority_ref.verifier_profile_id,
            audience,
            key_id,
            algorithm,
        )?;
        let signature = match_attestation_tag_digest(&key_digest, secret_hex, &payload_digest)?;
        Ok(AttestationProof {
            key_id: key_id.to_owned(),
            algorithm: algorithm.to_owned(),
            signature,
            bound_audience: audience.to_owned(),
            embedded_key_material: None,
        })
    }

    /// Builds a canonical [`JoinMatchReconstructionProof`] binding `witness`,
    /// `trust_snapshot_digest`, `audience`, authoritative inventory, verified prefixes,
    /// and resolved right bag digests.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCoverageError`] if any digest, identifier, or witness field is invalid.
    pub fn build_match_reconstruction_proof(
        witness: &JoinMatchWitness,
        trust_snapshot_digest: &str,
        audience: &str,
        authoritative_inventory_digest: impl Into<String>,
        verified_prefix_digests: &[String],
        resolved_right_digests: &[String],
        budget: &JoinCoverageBudget,
    ) -> Result<JoinMatchReconstructionProof, JoinCoverageError> {
        let limits = &EvidenceLimits::DEFAULT;
        let mut sort_budget = SortWorkBudget::new(limits.max_sort_work);
        let normalized = validate_join_match_witness(witness, budget)?;
        let witness_digest = join_match_witness_digest_hex(&normalized, budget)?;
        let authoritative_inventory_digest = authoritative_inventory_digest.into();
        validate_digest_hex(trust_snapshot_digest, "trustSnapshotDigest")?;
        validate_identifier(audience, "audience", limits)?;
        validate_digest_hex(
            &authoritative_inventory_digest,
            "authoritativeInventoryDigest",
        )?;
        let verified_prefix_digests = canonicalize_digest_set(
            verified_prefix_digests,
            "prefixDigest",
            "verifiedPrefixDigests",
            true,
            limits.max_segments,
            &mut sort_budget,
        )?;
        let resolved_right_digests = canonicalize_digest_set(
            resolved_right_digests,
            "rightBagDigest",
            "resolvedRightDigests",
            false,
            limits.max_segments,
            &mut sort_budget,
        )?;
        let reconstruction_receipt_digest = match_reconstruction_receipt_digest(
            &normalized,
            &witness_digest,
            trust_snapshot_digest,
            audience,
            &authoritative_inventory_digest,
            &verified_prefix_digests,
            &resolved_right_digests,
        )?;
        Ok(JoinMatchReconstructionProof {
            authoritative_inventory_digest,
            verified_prefix_digests,
            resolved_right_digests,
            bound_audience: audience.to_owned(),
            reconstruction_receipt_digest,
        })
    }
}

impl EvidenceVerifier for OfflineJoinWitnessVerifier {
    fn verify_attestation(
        &self,
        ctx: &AttestationContext<'_>,
        proof: &AttestationProof,
    ) -> AdapterVerdict {
        self.inner.verify_attestation(ctx, proof)
    }

    fn verify_reconstruction(
        &self,
        ctx: &ReconstructionContext<'_>,
        proof: &ReconstructionProof,
    ) -> AdapterVerdict {
        self.inner.verify_reconstruction(ctx, proof)
    }
}

impl JoinWitnessVerifier for OfflineJoinWitnessVerifier {
    fn verify_match_attestation(
        &self,
        ctx: &JoinMatchAttestationContext<'_>,
        proof: &AttestationProof,
    ) -> AdapterVerdict {
        if proof.algorithm != ctx.trusted_key.algorithm {
            return AdapterVerdict::Invalid {
                detail: format!(
                    "match attestation algorithm {:?} disagrees with pinned key algorithm {:?}",
                    proof.algorithm, ctx.trusted_key.algorithm
                ),
            };
        }
        let Some(registered) = self.keys.get(&proof.key_id) else {
            return AdapterVerdict::Unavailable {
                detail: format!(
                    "verification key material for {:?} is not loaded offline",
                    proof.key_id
                ),
            };
        };
        if registered.algorithm != ctx.trusted_key.algorithm
            || !constant_time_eq(
                registered.key_digest.as_bytes(),
                ctx.trusted_key.key_digest.as_bytes(),
            )
        {
            return AdapterVerdict::Invalid {
                detail: format!(
                    "loaded key material for {:?} disagrees with pinned trust snapshot keyDigest",
                    proof.key_id
                ),
            };
        }

        let Ok(payload_digest) = match_attestation_payload_digest(
            ctx.witness_digest,
            ctx.trust_snapshot_digest,
            &ctx.witness.authority_ref.issuer_id,
            &ctx.witness.authority_ref.verifier_profile_id,
            ctx.expected_audience,
            &proof.key_id,
            &proof.algorithm,
        ) else {
            return AdapterVerdict::Invalid {
                detail: "failed to canonicalize match attestation payload".to_owned(),
            };
        };

        let Ok(expected_tag) = match_attestation_tag_digest(
            &registered.key_digest,
            &registered.secret_hex,
            &payload_digest,
        ) else {
            return AdapterVerdict::Invalid {
                detail: "failed to compute match attestation tag".to_owned(),
            };
        };

        if !constant_time_eq(proof.signature.as_bytes(), expected_tag.as_bytes()) {
            return AdapterVerdict::Invalid {
                detail: "join match witness attestation signature verification failed".to_owned(),
            };
        }

        AdapterVerdict::Authenticated {
            proof_digest: payload_digest,
        }
    }

    fn verify_match_reconstruction(
        &self,
        ctx: &JoinMatchReconstructionContext<'_>,
        proof: &JoinMatchReconstructionProof,
    ) -> AdapterVerdict {
        let limits = &EvidenceLimits::DEFAULT;
        let mut sort_budget = SortWorkBudget::new(limits.max_sort_work);

        let (prefixes, resolved_right, expected_receipt) =
            match validate_match_reconstruction_proof(ctx, proof, limits, &mut sort_budget) {
                Ok(validated) => validated,
                Err(detail) => return AdapterVerdict::Invalid { detail },
            };

        let right_subj = &ctx.witness.ordered_subjects[1];
        let key = (
            right_subj.provider_kind.clone(),
            right_subj.namespace.clone(),
            right_subj.native_cut_digest.clone(),
            right_subj.branch_id.clone(),
        );
        let Some(records) = self.match_inventories.get(&key) else {
            return AdapterVerdict::Unavailable {
                detail: "authoritative join match inventory is not available offline".to_owned(),
            };
        };

        let matched = records.iter().any(|inv| {
            inv.inventory_digest == proof.authoritative_inventory_digest
                && inv.right_relation == right_subj.relation
                && inv.coverage_mode == ctx.witness.coverage_mode
                && inv.right_predicates_digest == ctx.witness.right_predicates_digest
                && inv.right_full_content_digest == ctx.witness.right_full_content_digest
                && inv.right_total_row_count == ctx.witness.right_total_row_count
                && inv.key_multiplicities == ctx.witness.key_multiplicities
                && inv.verified_prefix_digests == prefixes
                && inv.resolved_right_digests == resolved_right
        });
        if !matched {
            return AdapterVerdict::Invalid {
                detail: "join match witness disagrees with registered authoritative cut inventory"
                    .to_owned(),
            };
        }

        AdapterVerdict::Authenticated {
            proof_digest: expected_receipt,
        }
    }
}

/// Internal result of authority, scope, horizon, and cryptographic/reconstruction checks
/// on a [`JoinMatchWitness`].
pub(crate) struct MatchAuthorityVerification {
    pub(crate) rejections: Vec<WitnessRejectionReason>,
    pub(crate) gaps: Vec<WitnessGapReason>,
    pub(crate) effective_window: Option<ValidityWindow>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal authority verification bundles immutable admission inputs"
)]
pub(crate) fn verify_match_witness_authority(
    witness: &JoinMatchWitness,
    witness_digest: &str,
    proof: &JoinMatchWitnessProof,
    snapshot: &TrustSnapshot,
    snapshot_digest: &str,
    expected_audience: &str,
    expected_scope_digest: &str,
    evaluation_time: UtcTimestamp,
    live_revocation_verified: bool,
    verifier: &dyn JoinWitnessVerifier,
) -> MatchAuthorityVerification {
    let mut rejections = Vec::new();
    let mut gaps = Vec::new();

    match witness.check_result {
        WitnessCheckResult::Verified => {}
        WitnessCheckResult::Failed => rejections.push(WitnessRejectionReason::WitnessCheckFailed),
        WitnessCheckResult::Indeterminate => gaps.push(WitnessGapReason::WitnessCheckIndeterminate),
    }

    if let Some(pinned) = witness.authority_ref.trust_snapshot_digest.as_deref() {
        if pinned != snapshot_digest {
            rejections.push(WitnessRejectionReason::TrustSnapshotMismatch);
        }
    } else if snapshot.require_pinned_snapshot_digest {
        gaps.push(WitnessGapReason::MissingTrustSnapshotBinding);
    }

    check_match_proof_structure(witness, proof, snapshot, expected_audience, &mut rejections);

    let issuer_id = witness.authority_ref.issuer_id.as_str();
    let authority = if snapshot.is_issuer_revoked(issuer_id) {
        rejections.push(WitnessRejectionReason::AuthorityRevoked {
            issuer_id: issuer_id.to_owned(),
        });
        None
    } else if let Some(auth) = snapshot.authority(issuer_id) {
        check_match_issuer_scope(
            witness,
            expected_audience,
            expected_scope_digest,
            auth,
            &mut rejections,
        );
        Some(auth)
    } else {
        gaps.push(WitnessGapReason::UnknownAuthority {
            issuer_id: issuer_id.to_owned(),
        });
        None
    };

    if rejections.is_empty() {
        run_match_adapter(
            witness,
            witness_digest,
            snapshot_digest,
            expected_audience,
            proof,
            authority,
            verifier,
            &mut rejections,
            &mut gaps,
        );
    }

    let effective_window = check_match_horizons(
        witness,
        snapshot,
        authority,
        evaluation_time,
        live_revocation_verified,
        &mut rejections,
        &mut gaps,
    );

    MatchAuthorityVerification {
        rejections,
        gaps,
        effective_window,
    }
}

fn check_match_proof_structure(
    witness: &JoinMatchWitness,
    proof: &JoinMatchWitnessProof,
    snapshot: &TrustSnapshot,
    expected_audience: &str,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    match (witness.authority_ref.authority_kind, proof) {
        (_, JoinMatchWitnessProof::None | JoinMatchWitnessProof::HistoryUnavailable { .. }) => {}
        (AuthorityKind::Attested, JoinMatchWitnessProof::Attestation(att)) => {
            if att.embedded_key_material.is_some() {
                rejections.push(WitnessRejectionReason::SelfAuthorizedKeyForbidden);
            }
            if snapshot.is_key_revoked(&att.key_id) {
                rejections.push(WitnessRejectionReason::KeyRevoked {
                    key_id: att.key_id.clone(),
                });
            }
            if att.bound_audience != expected_audience {
                rejections.push(WitnessRejectionReason::AudienceOrScopeMismatch {
                    detail: "match attestation boundAudience disagrees with expected audience",
                });
            }
        }
        (AuthorityKind::Reconstructed, JoinMatchWitnessProof::LocalReconstruction(rec)) => {
            if rec.bound_audience != expected_audience {
                rejections.push(WitnessRejectionReason::AudienceOrScopeMismatch {
                    detail: "match reconstruction boundAudience disagrees with expected audience",
                });
            }
        }
        (AuthorityKind::Attested, JoinMatchWitnessProof::LocalReconstruction(_))
        | (AuthorityKind::Reconstructed, JoinMatchWitnessProof::Attestation(_)) => {
            rejections.push(WitnessRejectionReason::AuthorityKindProofMismatch);
        }
    }
}

fn check_match_issuer_scope(
    witness: &JoinMatchWitness,
    expected_audience: &str,
    expected_scope_digest: &str,
    authority: &TrustedAuthority,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    let scope = &authority.scope;
    let issuer = || authority.issuer_id.clone();

    if !scope
        .allowed_authority_kinds
        .contains(&witness.authority_ref.authority_kind)
    {
        rejections.push(WitnessRejectionReason::IssuerScopeViolation {
            issuer_id: issuer(),
            dimension: "authorityKind",
        });
    }
    if !scope
        .allowed_verifier_profiles
        .iter()
        .any(|p| p == &witness.authority_ref.verifier_profile_id)
    {
        rejections.push(WitnessRejectionReason::IssuerScopeViolation {
            issuer_id: issuer(),
            dimension: "verifierProfileId",
        });
    }
    for subj in &witness.ordered_subjects {
        if !scope
            .allowed_providers
            .iter()
            .any(|p| p == &subj.provider_kind)
        {
            rejections.push(WitnessRejectionReason::IssuerScopeViolation {
                issuer_id: issuer(),
                dimension: "providerKind",
            });
        }
        if !scope
            .allowed_namespaces
            .iter()
            .any(|n| n == &subj.namespace)
        {
            rejections.push(WitnessRejectionReason::IssuerScopeViolation {
                issuer_id: issuer(),
                dimension: "namespace",
            });
        }
        if !scope.allowed_layers.contains(&Layer::Silver) {
            rejections.push(WitnessRejectionReason::IssuerScopeViolation {
                issuer_id: issuer(),
                dimension: "layer",
            });
        }
        if !scope.allowed_relations.iter().any(|r| r == &subj.relation) {
            rejections.push(WitnessRejectionReason::IssuerScopeViolation {
                issuer_id: issuer(),
                dimension: "relation",
            });
        }
    }
    if !scope
        .allowed_audiences
        .iter()
        .any(|a| a == expected_audience)
    {
        rejections.push(WitnessRejectionReason::IssuerScopeViolation {
            issuer_id: issuer(),
            dimension: "audience",
        });
    }
    if !scope.allowed_scope_digests.is_empty()
        && !scope
            .allowed_scope_digests
            .iter()
            .any(|d| d == expected_scope_digest)
    {
        rejections.push(WitnessRejectionReason::IssuerScopeViolation {
            issuer_id: issuer(),
            dimension: "scopeDigest",
        });
    }
    let required_claim = match witness.coverage_mode {
        JoinMatchCoverageMode::FullRightRelation => CompletenessKind::CompleteRelation,
        JoinMatchCoverageMode::KeyScopedMultiplicities => CompletenessKind::CompleteKeySet,
        JoinMatchCoverageMode::EmptyLeftNoScan => CompletenessKind::EmptyCompleteRange,
    };
    if !scope.allowed_claim_kinds.contains(&required_claim) {
        rejections.push(WitnessRejectionReason::IssuerScopeViolation {
            issuer_id: issuer(),
            dimension: "claimKind",
        });
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "adapter dispatch binds immutable witness, snapshot, proof, and outcome accumulators"
)]
fn run_match_adapter(
    witness: &JoinMatchWitness,
    witness_digest: &str,
    snapshot_digest: &str,
    expected_audience: &str,
    proof: &JoinMatchWitnessProof,
    authority: Option<&TrustedAuthority>,
    verifier: &dyn JoinWitnessVerifier,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) {
    match proof {
        JoinMatchWitnessProof::None => {
            gaps.push(WitnessGapReason::MissingVerificationEvidence);
        }
        JoinMatchWitnessProof::HistoryUnavailable { detail } => {
            gaps.push(WitnessGapReason::HistoryUnavailable {
                detail: detail.clone(),
            });
        }
        JoinMatchWitnessProof::Attestation(att) => {
            let Some(auth) = authority else {
                return;
            };
            let Some(trusted_key) = auth.pinned_key(&att.key_id) else {
                rejections.push(WitnessRejectionReason::UntrustedSigningKey {
                    issuer_id: auth.issuer_id.clone(),
                    key_id: att.key_id.clone(),
                });
                return;
            };
            if trusted_key.status == KeyStatus::Revoked {
                rejections.push(WitnessRejectionReason::KeyRevoked {
                    key_id: trusted_key.key_id.clone(),
                });
                return;
            }
            let ctx = JoinMatchAttestationContext {
                witness,
                witness_digest,
                trust_snapshot_digest: snapshot_digest,
                trusted_key,
                expected_audience,
            };
            match verifier.verify_match_attestation(&ctx, att) {
                AdapterVerdict::Authenticated { .. } => {}
                AdapterVerdict::Invalid { detail } => {
                    rejections.push(WitnessRejectionReason::InvalidAttestation { detail });
                }
                AdapterVerdict::Unavailable { detail } => {
                    gaps.push(WitnessGapReason::HistoryUnavailable { detail });
                }
            }
        }
        JoinMatchWitnessProof::LocalReconstruction(rec) => {
            if authority.is_none() {
                return;
            }
            let ctx = JoinMatchReconstructionContext {
                witness,
                witness_digest,
                trust_snapshot_digest: snapshot_digest,
                expected_audience,
            };
            match verifier.verify_match_reconstruction(&ctx, rec) {
                AdapterVerdict::Authenticated { .. } => {}
                AdapterVerdict::Invalid { detail } => {
                    rejections.push(WitnessRejectionReason::ReconstructionFailed { detail });
                }
                AdapterVerdict::Unavailable { detail } => {
                    gaps.push(WitnessGapReason::HistoryUnavailable { detail });
                }
            }
        }
    }
}

fn check_match_horizons(
    witness: &JoinMatchWitness,
    snapshot: &TrustSnapshot,
    authority: Option<&TrustedAuthority>,
    evaluation_time: UtcTimestamp,
    live_revocation_verified: bool,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) -> Option<ValidityWindow> {
    if snapshot.freshness_policy == FreshnessPolicy::RequireLiveRevocation
        && !live_revocation_verified
    {
        gaps.push(WitnessGapReason::FreshnessUnavailable);
    }

    let snap_window = match snapshot.validity_window() {
        Ok(w) => w,
        Err(err) => {
            rejections.push(WitnessRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
            return None;
        }
    };
    let snap_status = snap_window.status_at(evaluation_time);
    if snap_status != WindowStatus::Active {
        gaps.push(WitnessGapReason::StaleTrustSnapshot {
            status: snap_status,
        });
    }

    let mut eff_from = snap_window.valid_from();
    let mut eff_until = snap_window.valid_until();

    if let Some(auth) = authority
        && !apply_optional_horizon_bounds(
            auth.valid_from.as_deref(),
            auth.valid_until.as_deref(),
            evaluation_time,
            &mut eff_from,
            &mut eff_until,
            rejections,
            gaps,
            |status| WitnessGapReason::StaleAuthority {
                issuer_id: auth.issuer_id.clone(),
                status,
            },
        )
    {
        return None;
    }

    if snapshot.require_witness_expiry && witness.authority_ref.valid_until.is_none() {
        gaps.push(WitnessGapReason::MissingWitnessExpiry);
    }
    if !apply_optional_horizon_bounds(
        witness.authority_ref.valid_from.as_deref(),
        witness.authority_ref.valid_until.as_deref(),
        evaluation_time,
        &mut eff_from,
        &mut eff_until,
        rejections,
        gaps,
        |status| match status {
            WindowStatus::NotYetValid => WitnessGapReason::WitnessNotYetValid,
            WindowStatus::Expired | WindowStatus::Active => WitnessGapReason::WitnessExpired,
        },
    ) {
        return None;
    }

    if witness.effective_valid_from > eff_from {
        eff_from = witness.effective_valid_from;
    }
    if witness.effective_valid_until < eff_until {
        eff_until = witness.effective_valid_until;
    }

    ValidityWindow::new(eff_from, eff_until, "effectiveJoinWindow").ok()
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper narrows optional half-open UTC bounds and records gaps or parse errors"
)]
fn apply_optional_horizon_bounds(
    raw_from: Option<&str>,
    raw_until: Option<&str>,
    evaluation_time: UtcTimestamp,
    eff_from: &mut UtcTimestamp,
    eff_until: &mut UtcTimestamp,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
    gap_for: impl Fn(WindowStatus) -> WitnessGapReason,
) -> bool {
    if let Some(from_s) = raw_from {
        let f = match UtcTimestamp::parse(from_s) {
            Ok(ts) => ts,
            Err(err) => {
                rejections.push(WitnessRejectionReason::MalformedInput {
                    detail: err.to_string(),
                });
                return false;
            }
        };
        if evaluation_time < f {
            gaps.push(gap_for(WindowStatus::NotYetValid));
        }
        if f > *eff_from {
            *eff_from = f;
        }
    }
    if let Some(until_s) = raw_until {
        let u = match UtcTimestamp::parse(until_s) {
            Ok(ts) => ts,
            Err(err) => {
                rejections.push(WitnessRejectionReason::MalformedInput {
                    detail: err.to_string(),
                });
                return false;
            }
        };
        if evaluation_time >= u {
            gaps.push(gap_for(WindowStatus::Expired));
        }
        if u < *eff_until {
            *eff_until = u;
        }
    }
    true
}

fn validate_match_reconstruction_proof(
    ctx: &JoinMatchReconstructionContext<'_>,
    proof: &JoinMatchReconstructionProof,
    limits: &EvidenceLimits,
    sort_budget: &mut SortWorkBudget,
) -> Result<(Vec<String>, Vec<String>, String), String> {
    if validate_digest_hex(
        &proof.authoritative_inventory_digest,
        "authoritativeInventoryDigest",
    )
    .is_err()
        || validate_digest_hex(
            &proof.reconstruction_receipt_digest,
            "reconstructionReceiptDigest",
        )
        .is_err()
        || validate_identifier(&proof.bound_audience, "boundAudience", limits).is_err()
    {
        return Err("malformed match reconstruction proof fields".to_owned());
    }

    let prefixes = canonicalize_digest_set(
        &proof.verified_prefix_digests,
        "prefixDigest",
        "verifiedPrefixDigests",
        true,
        limits.max_segments,
        sort_budget,
    )
    .map_err(|_| "invalid verifiedPrefixDigests in match reconstruction proof".to_owned())?;
    let resolved_right = canonicalize_digest_set(
        &proof.resolved_right_digests,
        "rightBagDigest",
        "resolvedRightDigests",
        false,
        limits.max_segments,
        sort_budget,
    )
    .map_err(|_| "invalid resolvedRightDigests in match reconstruction proof".to_owned())?;

    let expected_right = expected_witness_right_digests(ctx.witness).map_err(str::to_owned)?;
    if resolved_right != expected_right {
        return Err(
            "match reconstruction resolvedRightDigests disagrees with witness right bag digests"
                .to_owned(),
        );
    }

    let expected_receipt = match_reconstruction_receipt_digest(
        ctx.witness,
        ctx.witness_digest,
        ctx.trust_snapshot_digest,
        ctx.expected_audience,
        &proof.authoritative_inventory_digest,
        &prefixes,
        &resolved_right,
    )
    .map_err(|_| "failed to canonicalize match reconstruction receipt".to_owned())?;

    if !constant_time_eq(
        proof.reconstruction_receipt_digest.as_bytes(),
        expected_receipt.as_bytes(),
    ) {
        return Err("match reconstruction receipt digest mismatch".to_owned());
    }

    Ok((prefixes, resolved_right, expected_receipt))
}

fn canonicalize_inventory_multiplicities(
    multiplicities: &[JoinKeyMultiplicity],
) -> Result<Vec<JoinKeyMultiplicity>, JoinCoverageError> {
    if multiplicities.len() > DEFAULT_MAX_DISTINCT_KEYS {
        return Err(JoinCoverageError::LimitExceeded {
            limit: "maxDistinctKeys",
            context: "matchInventory.keyMultiplicities".to_owned(),
            observed: multiplicities.len(),
            max: DEFAULT_MAX_DISTINCT_KEYS,
        });
    }
    let (empty_bag_digest, _) = canonical_segment_rows_digest_hex(&[])?;
    let mut expected_arity: Option<usize> = None;
    let mut seen: BTreeSet<JoinKeyTuple> = BTreeSet::new();
    let mut out = Vec::with_capacity(multiplicities.len());

    for (idx, entry) in multiplicities.iter().enumerate() {
        let path = format!("matchInventory.keyMultiplicities[{idx}]");
        let _ = JoinKeyTuple::new(entry.key.components.clone())?;
        let arity = entry.key.components.len();
        if let Some(exp) = expected_arity {
            if arity != exp {
                return Err(JoinCoverageError::InvalidKeyScalar {
                    context: format!("{path}.key"),
                    reason: format!("expected {exp} key components, found {arity}"),
                });
            }
        } else {
            expected_arity = Some(arity);
        }
        validate_safe_u64(entry.right_match_count, &format!("{path}.rightMatchCount"))?;
        validate_digest_hex(&entry.right_bag_digest, &format!("{path}.rightBagDigest"))?;
        if entry.right_match_count == 0 && entry.right_bag_digest != empty_bag_digest {
            return Err(JoinCoverageError::InvalidShape(format!(
                "{path}.rightBagDigest must equal canonical empty-bag digest when rightMatchCount == 0"
            )));
        }
        if entry.right_match_count > 0 && entry.right_bag_digest == empty_bag_digest {
            return Err(JoinCoverageError::InvalidShape(format!(
                "{path}.rightBagDigest cannot be empty-bag digest when rightMatchCount > 0"
            )));
        }
        if !seen.insert(entry.key.clone()) {
            return Err(JoinCoverageError::DuplicateKey {
                context: "matchInventory.keyMultiplicities".to_owned(),
                key: format!("{:?}", entry.key),
            });
        }
        out.push(entry.clone());
    }

    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

fn validate_inventory_coverage_mode(
    coverage_mode: JoinMatchCoverageMode,
    right_full_content_digest: Option<&str>,
    right_total_row_count: Option<u64>,
    key_multiplicities: &[JoinKeyMultiplicity],
) -> Result<(), JoinCoverageError> {
    match coverage_mode {
        JoinMatchCoverageMode::FullRightRelation => {
            if right_full_content_digest.is_none() || right_total_row_count.is_none() {
                return Err(JoinCoverageError::InvalidShape(
                    "full_right_relation inventory must declare rightFullContentDigest and rightTotalRowCount"
                        .to_owned(),
                ));
            }
        }
        JoinMatchCoverageMode::KeyScopedMultiplicities => {
            if right_full_content_digest.is_some() || right_total_row_count.is_some() {
                return Err(JoinCoverageError::InvalidShape(
                    "key_scoped_multiplicities inventory must not declare full-relation digest or row count"
                        .to_owned(),
                ));
            }
        }
        JoinMatchCoverageMode::EmptyLeftNoScan => {
            if !key_multiplicities.is_empty()
                || right_full_content_digest.is_some()
                || right_total_row_count.is_some()
            {
                return Err(JoinCoverageError::InvalidShape(
                    "empty_left_no_scan inventory must have empty multiplicities and no right scan metadata"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn expected_witness_right_digests(witness: &JoinMatchWitness) -> Result<Vec<String>, &'static str> {
    expected_right_digests_for_parts(
        witness.coverage_mode,
        witness.right_full_content_digest.as_deref(),
        &witness.key_multiplicities,
    )
}

fn expected_right_digests_for_parts(
    coverage_mode: JoinMatchCoverageMode,
    right_full_content_digest: Option<&str>,
    key_multiplicities: &[JoinKeyMultiplicity],
) -> Result<Vec<String>, &'static str> {
    match coverage_mode {
        JoinMatchCoverageMode::EmptyLeftNoScan => {
            if !key_multiplicities.is_empty() || right_full_content_digest.is_some() {
                return Err(
                    "empty_left_no_scan witness must not carry right multiplicities or full content digest",
                );
            }
            Ok(Vec::new())
        }
        JoinMatchCoverageMode::KeyScopedMultiplicities => {
            if right_full_content_digest.is_some() {
                return Err(
                    "key_scoped_multiplicities witness must not carry rightFullContentDigest",
                );
            }
            let digests: BTreeSet<String> = key_multiplicities
                .iter()
                .map(|m| m.right_bag_digest.clone())
                .collect();
            Ok(digests.into_iter().collect())
        }
        JoinMatchCoverageMode::FullRightRelation => {
            let Some(full_digest) = right_full_content_digest else {
                return Err("full_right_relation witness missing rightFullContentDigest");
            };
            let mut digests: BTreeSet<String> = key_multiplicities
                .iter()
                .map(|m| m.right_bag_digest.clone())
                .collect();
            digests.insert(full_digest.to_owned());
            Ok(digests.into_iter().collect())
        }
    }
}

fn match_attestation_payload_digest(
    witness_digest: &str,
    trust_snapshot_digest: &str,
    issuer_id: &str,
    verifier_profile_id: &str,
    audience: &str,
    key_id: &str,
    algorithm: &str,
) -> Result<String, JoinCoverageError> {
    let payload = json!({
        "algorithm": algorithm,
        "audience": audience,
        "issuerId": issuer_id,
        "keyId": key_id,
        "trustSnapshotDigest": trust_snapshot_digest,
        "verifierProfileId": verifier_profile_id,
        "witnessDigest": witness_digest,
    });
    Ok(domain_digest_hex(
        JOIN_WITNESS_ATTESTATION_PAYLOAD_DOMAIN,
        &payload,
    )?)
}

fn match_attestation_tag_digest(
    key_digest: &str,
    secret_hex: &str,
    payload_digest: &str,
) -> Result<String, JoinCoverageError> {
    let payload = json!({
        "keyDigest": key_digest,
        "keySecret": secret_hex,
        "payloadDigest": payload_digest,
    });
    Ok(domain_digest_hex(
        JOIN_WITNESS_ATTESTATION_TAG_DOMAIN,
        &payload,
    )?)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MatchReconstructionReceiptPayload<'a> {
    audience: &'a str,
    authoritative_inventory_digest: &'a str,
    coverage_mode: JoinMatchCoverageMode,
    key_multiplicities: &'a [JoinKeyMultiplicity],
    resolved_right_digests: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    right_full_content_digest: Option<&'a str>,
    right_predicates_digest: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    right_total_row_count: Option<u64>,
    trust_snapshot_digest: &'a str,
    verified_prefix_digests: &'a [String],
    witness_digest: &'a str,
}

fn match_reconstruction_receipt_digest(
    witness: &JoinMatchWitness,
    witness_digest: &str,
    trust_snapshot_digest: &str,
    audience: &str,
    authoritative_inventory_digest: &str,
    verified_prefix_digests: &[String],
    resolved_right_digests: &[String],
) -> Result<String, JoinCoverageError> {
    let payload = MatchReconstructionReceiptPayload {
        audience,
        authoritative_inventory_digest,
        coverage_mode: witness.coverage_mode,
        key_multiplicities: &witness.key_multiplicities,
        resolved_right_digests,
        right_full_content_digest: witness.right_full_content_digest.as_deref(),
        right_predicates_digest: &witness.right_predicates_digest,
        right_total_row_count: witness.right_total_row_count,
        trust_snapshot_digest,
        verified_prefix_digests,
        witness_digest,
    };
    let val = serde_json::to_value(&payload)
        .map_err(|err| JoinCoverageError::InvalidShape(err.to_string()))?;
    Ok(domain_digest_hex(JOIN_WITNESS_RECONSTRUCTION_DOMAIN, &val)?)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
