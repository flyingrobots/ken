//! Evidence verifier port ([`EvidenceVerifier`]) and built-in deterministic
//! offline verifier adapter ([`OfflineTrustVerifier`]) (`F05`: `EF04`).

use std::collections::BTreeMap;

use ken_canon::domain_digest_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::evidence::limits::{EvidenceLimits, SortWorkBudget};
use crate::evidence::subject::{
    canonicalize_digest_set, canonicalize_domain, validate_digest_hex, validate_identifier,
};
use crate::evidence::{CompletenessKind, CoverageWitness, PopulationDomain, witness_digest_hex};
use crate::ir::Layer;
use crate::trust::error::TrustError;
use crate::trust::snapshot::TrustedKey;

/// Digest domain for pinned public verification key commitments.
pub const TRUST_KEY_DOMAIN: &str = "ken.trust-key/v1";

/// Digest domain for the signed payload of a coverage attestation.
pub const ATTESTATION_PAYLOAD_DOMAIN: &str = "ken.coverage-attestation-payload/v1";

/// Digest domain for the keyed authentication tag of a coverage attestation.
pub const ATTESTATION_TAG_DOMAIN: &str = "ken.coverage-attestation-tag/v1";

/// Digest domain for local source reconstruction receipts.
pub const LOCAL_RECONSTRUCTION_DOMAIN: &str = "ken.local-reconstruction/v1";

/// Built-in deterministic domain-separated SHA-256 MAC algorithm identifier.
pub const KEN_HMAC_SHA256_ALG: &str = "ken-hmac-sha256/v1";

/// Authenticated attestation proof accompanying an [`crate::evidence::AuthorityKind::Attested`] witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestationProof {
    /// Identifier of the pinned key in [`crate::trust::TrustSnapshot`] that produced `signature`.
    pub key_id: String,
    /// Signature / authentication algorithm identifier.
    pub algorithm: String,
    /// Lowercase hex or encoded authentication tag / signature over the canonical attestation payload.
    pub signature: String,
    /// Audience explicitly bound inside the authenticated statement.
    pub bound_audience: String,
    /// Optional embedded key material supplied by an untrusted caller.
    ///
    /// RFC 10 §2 forbids embedded keys from authorizing themselves; any `Some(_)`
    /// value is rejected unconditionally by the admission gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_key_material: Option<String>,
}

/// Local reconstruction proof accompanying an [`crate::evidence::AuthorityKind::Reconstructed`] witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconstructionProof {
    /// Lowercase 64-hex SHA-256 digest of the authoritative cut inventory.
    pub authoritative_inventory_digest: String,
    /// Canonical set of verified committed prefix digests (lowercase 64-hex).
    pub verified_prefix_digests: Vec<String>,
    /// Canonical set of locally resolved segment content digests (lowercase 64-hex).
    pub resolved_segment_digests: Vec<String>,
    /// Audience explicitly bound to this reconstruction.
    pub bound_audience: String,
    /// Lowercase 64-hex canonical receipt digest binding witness, inventory, prefixes,
    /// resolved segments, audience, and trust snapshot.
    pub reconstruction_receipt_digest: String,
}

/// Mutually exclusive proof payload accompanying a [`CoverageWitness`] verification request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessProof {
    /// No cryptographic attestation or local reconstruction proof was supplied
    /// (e.g. only a nonempty verifier name or content digest is present).
    None,
    /// External or pinned verifier attestation proof.
    Attestation(AttestationProof),
    /// Local source-inventory reconstruction proof.
    LocalReconstruction(ReconstructionProof),
    /// Local history required for reconstruction is unavailable offline.
    HistoryUnavailable {
        /// Diagnostic detail explaining what source history is missing.
        detail: String,
    },
}

/// Verdict returned by an [`EvidenceVerifier`] adapter for a single proof check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum AdapterVerdict {
    /// Cryptographic attestation or local reconstruction succeeded.
    Authenticated {
        /// Canonical lowercase 64-hex digest identifying the verified proof artifact.
        proof_digest: String,
    },
    /// Proof was malformed, tampered, contradicted local source inventory, or failed verification.
    Invalid {
        /// Actionable diagnostic detail (never containing secret key material).
        detail: String,
    },
    /// Underlying verification material or committed history is unavailable offline.
    Unavailable {
        /// Actionable diagnostic detail explaining what is missing.
        detail: String,
    },
}

/// Admission-validated context passed to [`EvidenceVerifier::verify_attestation`].
#[derive(Debug, Clone, Copy)]
pub struct AttestationContext<'a> {
    /// Canonicalized coverage witness record.
    pub witness: &'a CoverageWitness,
    /// Lowercase 64-hex canonical digest of `witness`.
    pub witness_digest: &'a str,
    /// Lowercase 64-hex canonical digest of the active [`crate::trust::TrustSnapshot`].
    pub trust_snapshot_digest: &'a str,
    /// Active pinned key record authorized for `witness.authority_ref.issuer_id`.
    pub trusted_key: &'a TrustedKey,
    /// Expected bound audience verified by the admission layer.
    pub expected_audience: &'a str,
}

/// Admission-validated context passed to [`EvidenceVerifier::verify_reconstruction`].
#[derive(Debug, Clone, Copy)]
pub struct ReconstructionContext<'a> {
    /// Canonicalized coverage witness record.
    pub witness: &'a CoverageWitness,
    /// Lowercase 64-hex canonical digest of `witness`.
    pub witness_digest: &'a str,
    /// Lowercase 64-hex canonical digest of the active [`crate::trust::TrustSnapshot`].
    pub trust_snapshot_digest: &'a str,
    /// Expected bound audience verified by the admission layer.
    pub expected_audience: &'a str,
}

/// Port implemented by coverage witness authentication and local reconstruction adapters.
///
/// The admission gate (`verify_coverage_witness`) enforces all subject, catalog-pair,
/// temporal-axis, issuer-scope, revocation, and validity-horizon invariants before
/// invoking this adapter, so an adapter can never bypass binding checks.
pub trait EvidenceVerifier {
    /// Authenticates an [`AttestationProof`] against a pinned [`TrustedKey`].
    fn verify_attestation(
        &self,
        ctx: &AttestationContext<'_>,
        proof: &AttestationProof,
    ) -> AdapterVerdict;

    /// Verifies a [`ReconstructionProof`] against authoritative committed source history.
    fn verify_reconstruction(
        &self,
        ctx: &ReconstructionContext<'_>,
        proof: &ReconstructionProof,
    ) -> AdapterVerdict;
}

/// Authoritative committed cut inventory entry registered with [`OfflineTrustVerifier`].
#[derive(Debug, Clone, PartialEq)]
pub struct AuthoritativeInventoryRecord {
    /// Lowercase 64-hex SHA-256 digest of the authoritative cut inventory.
    pub inventory_digest: String,
    /// Provider kind bound by this inventory.
    pub provider_kind: String,
    /// Provider namespace bound by this inventory.
    pub namespace: String,
    /// Lowercase 64-hex SHA-256 native cut digest bound by this inventory.
    pub native_cut_digest: String,
    /// Verified analytical layer covered by the reconstructed segments.
    pub layer: Layer,
    /// Verified catalog relation covered by the reconstructed segments.
    pub relation: String,
    /// Verified completeness claim kind established by the reconstructed segments.
    pub claim_kind: CompletenessKind,
    /// Verified population domain established by the reconstructed segments.
    pub domain: PopulationDomain,
    /// Canonical set of committed prefix digests covered by this cut inventory.
    pub verified_prefix_digests: Vec<String>,
    /// Canonical set of resolved segment content digests produced from those prefixes.
    pub resolved_segment_digests: Vec<String>,
}

#[derive(Clone)]
struct RegisteredKey {
    algorithm: String,
    secret_hex: String,
    key_digest: String,
}

/// Deterministic offline [`EvidenceVerifier`] adapter using domain-separated SHA-256
/// key commitments, constant-time tag verification, and authoritative cut inventories.
#[derive(Default, Clone)]
pub struct OfflineTrustVerifier {
    keys: BTreeMap<String, RegisteredKey>,
    inventories: BTreeMap<(String, String, String), Vec<AuthoritativeInventoryRecord>>,
}

impl std::fmt::Debug for OfflineTrustVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print raw key material in Debug output.
        f.debug_struct("OfflineTrustVerifier")
            .field("registered_key_ids", &self.keys.keys().collect::<Vec<_>>())
            .field("registered_inventories", &self.inventories.len())
            .finish()
    }
}

impl OfflineTrustVerifier {
    /// Creates an empty offline verifier with zero registered keys or inventories.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes the canonical `ken.trust-key/v1` public key commitment digest for
    /// inclusion in a [`crate::trust::TrustSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if `key_id`, `algorithm`, or `secret_hex` is invalid.
    pub fn compute_key_digest(
        key_id: &str,
        algorithm: &str,
        secret_hex: &str,
    ) -> Result<String, TrustError> {
        let limits = &EvidenceLimits::DEFAULT;
        validate_identifier(key_id, "key.keyId", limits)?;
        validate_identifier(algorithm, "key.algorithm", limits)?;
        validate_digest_hex(secret_hex, "key.secretHex")?;
        let payload = json!({
            "algorithm": algorithm,
            "keyId": key_id,
            "materialHex": secret_hex,
        });
        Ok(domain_digest_hex(TRUST_KEY_DOMAIN, &payload)?)
    }

    /// Registers offline verification key material for `key_id` and returns its
    /// canonical `ken.trust-key/v1` public key commitment digest.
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
        let key_digest = Self::compute_key_digest(&key_id, &algorithm, &secret_hex)?;
        self.keys.insert(
            key_id,
            RegisteredKey {
                algorithm,
                secret_hex,
                key_digest: key_digest.clone(),
            },
        );
        Ok(key_digest)
    }

    /// Registers an authoritative cut inventory record for offline reconstruction checks.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if any digest or identifier in `record` is malformed.
    pub fn register_inventory(
        &mut self,
        record: AuthoritativeInventoryRecord,
    ) -> Result<(), TrustError> {
        let limits = &EvidenceLimits::DEFAULT;
        let mut budget = SortWorkBudget::new(limits.max_sort_work);
        validate_digest_hex(&record.inventory_digest, "inventory.inventoryDigest")?;
        validate_identifier(&record.provider_kind, "inventory.providerKind", limits)?;
        validate_identifier(&record.namespace, "inventory.namespace", limits)?;
        validate_digest_hex(&record.native_cut_digest, "inventory.nativeCutDigest")?;
        validate_identifier(&record.relation, "inventory.relation", limits)?;
        let domain = canonicalize_domain(&record.domain, "inventory.domain", limits, &mut budget)?;
        let verified_prefix_digests = canonicalize_digest_set(
            &record.verified_prefix_digests,
            "prefixDigest",
            "inventory.verifiedPrefixDigests",
            true,
            limits.max_segments,
            &mut budget,
        )?;
        let resolved_segment_digests = canonicalize_digest_set(
            &record.resolved_segment_digests,
            "segmentDigest",
            "inventory.resolvedSegmentDigests",
            true,
            limits.max_segments,
            &mut budget,
        )?;
        let key = (
            record.provider_kind.clone(),
            record.namespace.clone(),
            record.native_cut_digest.clone(),
        );
        let normalized = AuthoritativeInventoryRecord {
            inventory_digest: record.inventory_digest,
            provider_kind: record.provider_kind,
            namespace: record.namespace,
            native_cut_digest: record.native_cut_digest,
            layer: record.layer,
            relation: record.relation,
            claim_kind: record.claim_kind,
            domain,
            verified_prefix_digests,
            resolved_segment_digests,
        };
        let entries = self.inventories.entry(key).or_default();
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
    /// Returns [`TrustError`] if `witness` or any signing parameter is invalid.
    pub fn sign_attestation(
        witness: &CoverageWitness,
        trust_snapshot_digest: &str,
        audience: &str,
        key_id: &str,
        algorithm: &str,
        secret_hex: &str,
    ) -> Result<AttestationProof, TrustError> {
        let witness_digest = witness_digest_hex(witness)?;
        validate_digest_hex(trust_snapshot_digest, "trustSnapshotDigest")?;
        validate_identifier(audience, "audience", &EvidenceLimits::DEFAULT)?;
        let key_digest = Self::compute_key_digest(key_id, algorithm, secret_hex)?;
        let payload_digest = attestation_payload_digest(
            &witness_digest,
            trust_snapshot_digest,
            &witness.authority_ref.issuer_id,
            &witness.authority_ref.verifier_profile_id,
            audience,
            key_id,
            algorithm,
        )?;
        let signature = attestation_tag_digest(&key_digest, secret_hex, &payload_digest)?;
        Ok(AttestationProof {
            key_id: key_id.to_owned(),
            algorithm: algorithm.to_owned(),
            signature,
            bound_audience: audience.to_owned(),
            embedded_key_material: None,
        })
    }

    /// Builds a canonical [`ReconstructionProof`] binding `witness`, `trust_snapshot_digest`,
    /// `audience`, authoritative inventory, verified prefixes, and resolved segment digests.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if `witness` or any digest/identifier is invalid.
    pub fn build_reconstruction_proof(
        witness: &CoverageWitness,
        trust_snapshot_digest: &str,
        audience: &str,
        authoritative_inventory_digest: impl Into<String>,
        verified_prefix_digests: &[String],
        resolved_segment_digests: &[String],
    ) -> Result<ReconstructionProof, TrustError> {
        let limits = &EvidenceLimits::DEFAULT;
        let mut budget = SortWorkBudget::new(limits.max_sort_work);
        let witness_digest = witness_digest_hex(witness)?;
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
            &mut budget,
        )?;
        let resolved_segment_digests = canonicalize_digest_set(
            resolved_segment_digests,
            "segmentDigest",
            "resolvedSegmentDigests",
            true,
            limits.max_segments,
            &mut budget,
        )?;
        let reconstruction_receipt_digest = reconstruction_receipt_digest(
            &witness_digest,
            trust_snapshot_digest,
            audience,
            &authoritative_inventory_digest,
            &verified_prefix_digests,
            &resolved_segment_digests,
        )?;
        Ok(ReconstructionProof {
            authoritative_inventory_digest,
            verified_prefix_digests,
            resolved_segment_digests,
            bound_audience: audience.to_owned(),
            reconstruction_receipt_digest,
        })
    }
}

impl EvidenceVerifier for OfflineTrustVerifier {
    fn verify_attestation(
        &self,
        ctx: &AttestationContext<'_>,
        proof: &AttestationProof,
    ) -> AdapterVerdict {
        if let Err(detail) = validate_attestation_proof_structure(proof, &EvidenceLimits::DEFAULT) {
            return AdapterVerdict::Invalid { detail };
        }
        if proof.algorithm != ctx.trusted_key.algorithm {
            return AdapterVerdict::Invalid {
                detail: format!(
                    "attestation algorithm {:?} does not match pinned key algorithm {:?}",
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

        let Ok(payload_digest) = attestation_payload_digest(
            ctx.witness_digest,
            ctx.trust_snapshot_digest,
            &ctx.witness.authority_ref.issuer_id,
            &ctx.witness.authority_ref.verifier_profile_id,
            ctx.expected_audience,
            &proof.key_id,
            &proof.algorithm,
        ) else {
            return AdapterVerdict::Invalid {
                detail: "failed to canonicalize attestation payload".to_owned(),
            };
        };

        let Ok(expected_tag) = attestation_tag_digest(
            &registered.key_digest,
            &registered.secret_hex,
            &payload_digest,
        ) else {
            return AdapterVerdict::Invalid {
                detail: "failed to compute attestation verification tag".to_owned(),
            };
        };

        if !constant_time_eq(proof.signature.as_bytes(), expected_tag.as_bytes()) {
            return AdapterVerdict::Invalid {
                detail: "attestation signature verification failed".to_owned(),
            };
        }

        AdapterVerdict::Authenticated {
            proof_digest: payload_digest,
        }
    }

    fn verify_reconstruction(
        &self,
        ctx: &ReconstructionContext<'_>,
        proof: &ReconstructionProof,
    ) -> AdapterVerdict {
        let limits = &EvidenceLimits::DEFAULT;
        let mut budget = SortWorkBudget::new(limits.max_sort_work);

        // Validate proof structure and self-consistency BEFORE checking offline inventory
        // availability so independently malformed proofs always return Invalid (Rejected).
        let (prefixes, segments, expected_receipt) =
            match validate_reconstruction_proof(ctx, proof, limits, &mut budget) {
                Ok(validated) => validated,
                Err(detail) => return AdapterVerdict::Invalid { detail },
            };

        let key = (
            ctx.witness.subject.provider_kind.clone(),
            ctx.witness.subject.namespace.clone(),
            ctx.witness.subject.native_cut_digest.clone(),
        );
        let Some(records) = self.inventories.get(&key) else {
            return AdapterVerdict::Unavailable {
                detail: "authoritative cut inventory is not available offline".to_owned(),
            };
        };
        let Ok(witness_domain) =
            canonicalize_domain(&ctx.witness.domain, "witness.domain", limits, &mut budget)
        else {
            return AdapterVerdict::Invalid {
                detail: "witness domain failed canonicalization".to_owned(),
            };
        };

        let matched = records.iter().any(|inv| {
            inv.inventory_digest == proof.authoritative_inventory_digest
                && inv.verified_prefix_digests == prefixes
                && inv.resolved_segment_digests == segments
                && inv.layer == ctx.witness.layer
                && inv.relation == ctx.witness.relation
                && inv.claim_kind == ctx.witness.claim_kind
                && inv.domain == witness_domain
        });
        if !matched {
            return AdapterVerdict::Invalid {
                detail:
                    "candidate witness binding disagrees with registered authoritative reconstruction"
                        .to_owned(),
            };
        }

        AdapterVerdict::Authenticated {
            proof_digest: expected_receipt,
        }
    }
}

/// Validates the structural identifier invariants of an [`AttestationProof`].
pub(crate) fn validate_attestation_proof_structure(
    proof: &AttestationProof,
    limits: &EvidenceLimits,
) -> Result<(), String> {
    if validate_identifier(&proof.key_id, "proof.keyId", limits).is_err() {
        return Err("attestation proof has invalid keyId".to_owned());
    }
    if validate_identifier(&proof.algorithm, "proof.algorithm", limits).is_err() {
        return Err("attestation proof has invalid algorithm".to_owned());
    }
    if validate_identifier(&proof.signature, "proof.signature", limits).is_err() {
        return Err("attestation proof has invalid signature".to_owned());
    }
    if validate_identifier(&proof.bound_audience, "proof.boundAudience", limits).is_err() {
        return Err("attestation proof has invalid boundAudience".to_owned());
    }
    Ok(())
}

/// Validates the structural digest, non-empty canonical set, and witness-consistency
/// invariants of a [`ReconstructionProof`].
pub(crate) fn validate_reconstruction_proof_structure(
    witness: &CoverageWitness,
    proof: &ReconstructionProof,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<(Vec<String>, Vec<String>), String> {
    if validate_digest_hex(
        &proof.authoritative_inventory_digest,
        "authoritativeInventoryDigest",
    )
    .is_err()
    {
        return Err("reconstruction proof has invalid authoritativeInventoryDigest".to_owned());
    }
    if validate_digest_hex(
        &proof.reconstruction_receipt_digest,
        "reconstructionReceiptDigest",
    )
    .is_err()
    {
        return Err("reconstruction proof has invalid reconstructionReceiptDigest".to_owned());
    }
    if validate_identifier(&proof.bound_audience, "boundAudience", limits).is_err() {
        return Err("reconstruction proof has invalid boundAudience".to_owned());
    }
    let prefixes = canonicalize_digest_set(
        &proof.verified_prefix_digests,
        "prefixDigest",
        "verifiedPrefixDigests",
        true,
        limits.max_segments,
        budget,
    )
    .map_err(|_| "reconstruction proof has invalid prefix digests".to_owned())?;
    let segments = canonicalize_digest_set(
        &proof.resolved_segment_digests,
        "segmentDigest",
        "resolvedSegmentDigests",
        true,
        limits.max_segments,
        budget,
    )
    .map_err(|_| "reconstruction proof has invalid resolved segment digests".to_owned())?;
    if segments != witness.covered_content_digests {
        return Err(
            "resolved segment digests disagree with witness coveredContentDigests".to_owned(),
        );
    }

    Ok((prefixes, segments))
}

fn validate_reconstruction_proof(
    ctx: &ReconstructionContext<'_>,
    proof: &ReconstructionProof,
    limits: &EvidenceLimits,
    budget: &mut SortWorkBudget,
) -> Result<(Vec<String>, Vec<String>, String), String> {
    let (prefixes, segments) =
        validate_reconstruction_proof_structure(ctx.witness, proof, limits, budget)?;

    let expected_receipt = reconstruction_receipt_digest(
        ctx.witness_digest,
        ctx.trust_snapshot_digest,
        ctx.expected_audience,
        &proof.authoritative_inventory_digest,
        &prefixes,
        &segments,
    )
    .map_err(|_| "failed to canonicalize reconstruction receipt".to_owned())?;
    if !constant_time_eq(
        proof.reconstruction_receipt_digest.as_bytes(),
        expected_receipt.as_bytes(),
    ) {
        return Err("reconstruction receipt digest mismatch".to_owned());
    }

    Ok((prefixes, segments, expected_receipt))
}

fn attestation_payload_digest(
    witness_digest: &str,
    trust_snapshot_digest: &str,
    issuer_id: &str,
    verifier_profile_id: &str,
    audience: &str,
    key_id: &str,
    algorithm: &str,
) -> Result<String, TrustError> {
    let payload = json!({
        "algorithm": algorithm,
        "audience": audience,
        "issuerId": issuer_id,
        "keyId": key_id,
        "trustSnapshotDigest": trust_snapshot_digest,
        "verifierProfileId": verifier_profile_id,
        "witnessDigest": witness_digest,
    });
    Ok(domain_digest_hex(ATTESTATION_PAYLOAD_DOMAIN, &payload)?)
}

fn attestation_tag_digest(
    key_digest: &str,
    secret_hex: &str,
    payload_digest: &str,
) -> Result<String, TrustError> {
    let payload = json!({
        "keyDigest": key_digest,
        "keySecret": secret_hex,
        "payloadDigest": payload_digest,
    });
    Ok(domain_digest_hex(ATTESTATION_TAG_DOMAIN, &payload)?)
}

fn reconstruction_receipt_digest(
    witness_digest: &str,
    trust_snapshot_digest: &str,
    audience: &str,
    authoritative_inventory_digest: &str,
    verified_prefix_digests: &[String],
    resolved_segment_digests: &[String],
) -> Result<String, TrustError> {
    let payload = json!({
        "audience": audience,
        "authoritativeInventoryDigest": authoritative_inventory_digest,
        "resolvedSegmentDigests": resolved_segment_digests,
        "trustSnapshotDigest": trust_snapshot_digest,
        "verifiedPrefixDigests": verified_prefix_digests,
        "witnessDigest": witness_digest,
    });
    Ok(domain_digest_hex(LOCAL_RECONSTRUCTION_DOMAIN, &payload)?)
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
