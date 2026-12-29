//! Private checked-witness type ([`CheckedWitness`]) and admission-layer witness
//! verification entry points (`F05`: `EF04`).
//!
//! No caller-supplied boolean flag, nonempty verifier name, content digest, or legacy
//! S05 [`crate::ObligationEvidence`] can construct a [`CheckedWitness`]. Only
//! [`verify_coverage_witness`] and [`verify_manifest_witness`] can produce one after
//! verifying structural validity, complete subject/catalog-pair/axis/profile/audience/content
//! binding, pinned trust snapshot authority & scope, expiry horizon, and cryptographic
//! attestation or authoritative local reconstruction.

use crate::evidence::limits::{EvidenceLimits, SortWorkBudget};
use crate::evidence::subject::{canonicalize_digest_set, canonicalize_domain};
use crate::evidence::{
    AuthorityKind, CompletenessKind, ContentRef, CoverageDecisionStatus, CoverageManifest,
    CoverageWitness, DecisionObligation, EstablishmentKind, EvidenceError, EvidenceSubject,
    PopulationDomain, TemporalAxis, WitnessCheckResult, validate_coverage_manifest,
    validate_coverage_witness, witness_digest_hex,
};
use crate::ir::Layer;
use crate::trust::snapshot::{
    FreshnessPolicy, KeyStatus, PinnedCatalogPair, ScopeBinding, TrustSnapshot, TrustedAuthority,
    trust_snapshot_digest_hex, validate_trust_snapshot,
};
use crate::trust::timestamp::{UtcTimestamp, ValidityWindow, WindowStatus};
use crate::trust::verifier::{
    AdapterVerdict, AttestationContext, AttestationProof, EvidenceVerifier, ReconstructionContext,
    ReconstructionProof, WitnessProof, validate_attestation_proof_structure,
    validate_reconstruction_proof_structure,
};

/// Complete expected binding that a [`CoverageWitness`] must match to establish coverage.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpectedWitnessBinding {
    /// Complete expected semantic subject (all 10 fields checked independently).
    pub subject: EvidenceSubject,
    /// Pinned base `wesley-data-catalog/v2` + `ken.evidence-catalog/v1` companion digest pair.
    pub catalog_pair: PinnedCatalogPair,
    /// Expected analytical layer (`bronze`, `silver`, or `gold`).
    pub layer: Layer,
    /// Expected catalog relation name.
    pub relation: String,
    /// Expected completeness claim kind.
    pub claim_kind: CompletenessKind,
    /// Expected temporal axis (`fieldId` + `temporalRole`), if temporal coverage applies.
    pub temporal_axis: Option<TemporalAxis>,
    /// Expected verifier profile identifier.
    pub verifier_profile_id: String,
    /// Expected audience identifier bound by authority scope and authenticated proof.
    pub audience: String,
    /// Optional explicit `(audience, populationScope)` binding checked against `subject.scope_digest`.
    pub scope_binding: Option<ScopeBinding>,
    /// Optional exact expected population domain (normalized before comparison).
    pub domain: Option<PopulationDomain>,
    /// Expected covered content digests (lowercase 64-hex, normalized before comparison).
    pub covered_content_digests: Vec<String>,
    /// Optional expected instantiated requirement digest (e.g. join key set).
    pub instantiated_requirement_digest: Option<String>,
    /// Optional expected derivation digest for the instantiated requirement.
    pub derivation_digest: Option<String>,
}

/// Complete admission-layer verification request for a single [`CoverageWitness`].
#[derive(Debug, Clone, Copy)]
pub struct VerificationRequest<'a> {
    /// Candidate coverage witness record to verify.
    pub witness: &'a CoverageWitness,
    /// Exact semantic, catalog-pair, axis, profile, audience, and content expectations.
    pub expected: &'a ExpectedWitnessBinding,
    /// Mutually exclusive attestation or local reconstruction proof.
    pub proof: &'a WitnessProof,
    /// Pinned offline trust snapshot governing authority, scope, revocation, and freshness.
    pub trust_snapshot: &'a TrustSnapshot,
    /// Explicit injected UTC evaluation timestamp (zero ambient clock reads).
    pub evaluation_time: UtcTimestamp,
    /// Whether live revocation freshness was separately confirmed (used when
    /// `trust_snapshot.freshness_policy == FreshnessPolicy::RequireLiveRevocation`).
    pub live_revocation_verified: bool,
    /// Pinned validation limits.
    pub limits: &'a EvidenceLimits,
}

/// Verification request binding a [`CoverageManifest`] claim and segment descriptor
/// to its [`CoverageWitness`].
#[derive(Debug, Clone, Copy)]
pub struct ManifestVerificationRequest<'a> {
    /// Candidate coverage manifest declaring segments and coverage claims.
    pub manifest: &'a CoverageManifest,
    /// Claim identifier within `manifest.coverage_claims` to verify.
    pub claim_id: &'a str,
    /// Underlying witness verification request.
    pub witness_request: VerificationRequest<'a>,
}

/// Structured reason why a witness requires additional evidence (`RequiresEvidence`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessGapReason {
    /// Witness recorded an `Indeterminate` coverage check result.
    WitnessCheckIndeterminate,
    /// Witness issuer is not registered in the active pinned trust snapshot.
    UnknownAuthority {
        /// Unrecognized issuer identifier.
        issuer_id: String,
    },
    /// Trust policy requires witnesses to pin `trustSnapshotDigest`, and it was omitted.
    MissingTrustSnapshotBinding,
    /// No cryptographic attestation or local reconstruction proof was supplied
    /// (a nonempty verifier name or content digest alone establishes nothing).
    MissingVerificationEvidence,
    /// Local reconstruction history or verification key material is unavailable offline.
    HistoryUnavailable {
        /// Actionable explanation of what was unavailable.
        detail: String,
    },
    /// Trust policy requires live revocation freshness that is unavailable offline.
    FreshnessUnavailable,
    /// Active pinned trust snapshot is outside its `[validFrom, validUntil)` validity horizon.
    StaleTrustSnapshot {
        /// Observed window status (`NotYetValid` or `Expired`).
        status: WindowStatus,
    },
    /// Authority entry in the trust snapshot is outside its own validity window.
    StaleAuthority {
        /// Issuer identifier.
        issuer_id: String,
        /// Observed window status.
        status: WindowStatus,
    },
    /// Trust policy requires explicit witness expiry (`validUntil`), and it was omitted.
    MissingWitnessExpiry,
    /// Witness validity window has not begun at `evaluation_time`.
    WitnessNotYetValid,
    /// Witness validity horizon has expired at `evaluation_time`.
    WitnessExpired,
    /// Referenced manifest claim is marked `Unestablished`.
    UnestablishedManifestClaim {
        /// Claim identifier.
        claim_id: String,
    },
}

impl WitnessGapReason {
    /// Returns the stable machine-readable reason code for this gap.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::WitnessCheckIndeterminate => "WITNESS_CHECK_INDETERMINATE",
            Self::UnknownAuthority { .. } => "UNKNOWN_AUTHORITY",
            Self::MissingTrustSnapshotBinding => "MISSING_TRUST_SNAPSHOT_BINDING",
            Self::MissingVerificationEvidence => "MISSING_VERIFICATION_EVIDENCE",
            Self::HistoryUnavailable { .. } => "HISTORY_UNAVAILABLE",
            Self::FreshnessUnavailable => "FRESHNESS_UNAVAILABLE",
            Self::StaleTrustSnapshot { .. } => "STALE_TRUST_SNAPSHOT",
            Self::StaleAuthority { .. } => "STALE_AUTHORITY",
            Self::MissingWitnessExpiry => "MISSING_WITNESS_EXPIRY",
            Self::WitnessNotYetValid => "WITNESS_NOT_YET_VALID",
            Self::WitnessExpired => "WITNESS_EXPIRED",
            Self::UnestablishedManifestClaim { .. } => "UNESTABLISHED_MANIFEST_CLAIM",
        }
    }
}

/// Structured reason why a witness was rejected as known-invalid (`Rejected`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessRejectionReason {
    /// Witness, manifest, trust snapshot, or validity window was structurally malformed.
    MalformedInput {
        /// Description of the structural failure.
        detail: String,
    },
    /// Witness recorded a `Failed` coverage check result.
    WitnessCheckFailed,
    /// Witness subject field disagreed with the expected subject binding.
    SubjectBindingMismatch {
        /// Exact subject field name that disagreed.
        field: &'static str,
    },
    /// Witness catalog digest or companion digest disagreed with the pinned catalog pair.
    CatalogPairMismatch {
        /// Which side of the catalog pair disagreed (`base` or `companion`).
        part: &'static str,
    },
    /// Witness layer disagreed with the expected analytical layer.
    LayerMismatch,
    /// Witness relation name disagreed with the expected relation.
    RelationMismatch,
    /// Witness claim kind disagreed with the expected completeness kind.
    ClaimKindMismatch,
    /// Witness temporal role or temporal interval field disagreed with the expected temporal axis.
    TemporalAxisMismatch {
        /// Explanation of the temporal axis disagreement.
        detail: &'static str,
    },
    /// Witness verifier profile disagreed with the expected verifier profile.
    VerifierProfileMismatch,
    /// Witness population domain disagreed with the expected population domain.
    DomainMismatch,
    /// Witness `coveredContentDigests` disagreed with the expected coverage content.
    CoverageContentMismatch,
    /// Witness `scopeDigest` or proof audience disagreed with the expected audience/scope binding.
    AudienceOrScopeMismatch {
        /// Explanation of the audience/scope disagreement.
        detail: &'static str,
    },
    /// Witness instantiated requirement or derivation digest disagreed with expectation.
    InstantiatedRequirementMismatch,
    /// Witness pinned a different `trustSnapshotDigest` than the active pinned trust snapshot.
    TrustSnapshotMismatch,
    /// Witness issuer is explicitly revoked in the trust snapshot.
    AuthorityRevoked {
        /// Revoked issuer identifier.
        issuer_id: String,
    },
    /// Signing key is explicitly revoked in the trust snapshot.
    KeyRevoked {
        /// Revoked key identifier.
        key_id: String,
    },
    /// Proof attempted to authenticate with an embedded key (`RFC 10 §2`).
    SelfAuthorizedKeyForbidden,
    /// Signing key is not pinned to the claimed issuer in the trust snapshot.
    UntrustedSigningKey {
        /// Claimed issuer identifier.
        issuer_id: String,
        /// Unpinned key identifier.
        key_id: String,
    },
    /// Known authority exceeded its explicitly granted scope in the trust snapshot.
    IssuerScopeViolation {
        /// Issuer identifier.
        issuer_id: String,
        /// Scope dimension that was exceeded.
        dimension: &'static str,
    },
    /// Proof variant contradicted `witness.authority_ref.authority_kind`.
    AuthorityKindProofMismatch,
    /// Cryptographic attestation verification failed.
    InvalidAttestation {
        /// Actionable failure detail.
        detail: String,
    },
    /// Local reconstruction verification failed against authoritative inventory.
    ReconstructionFailed {
        /// Actionable failure detail.
        detail: String,
    },
    /// Manifest claim or segment descriptor contradicted the witness.
    ManifestClaimMismatch {
        /// Actionable failure detail.
        detail: String,
    },
}

impl WitnessRejectionReason {
    /// Returns the stable machine-readable reason code for this rejection.
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::MalformedInput { .. } => "MALFORMED_INPUT",
            Self::WitnessCheckFailed => "WITNESS_CHECK_FAILED",
            Self::SubjectBindingMismatch { .. } => "SUBJECT_BINDING_MISMATCH",
            Self::CatalogPairMismatch { .. } => "CATALOG_PAIR_MISMATCH",
            Self::LayerMismatch => "LAYER_MISMATCH",
            Self::RelationMismatch => "RELATION_MISMATCH",
            Self::ClaimKindMismatch => "CLAIM_KIND_MISMATCH",
            Self::TemporalAxisMismatch { .. } => "TEMPORAL_AXIS_MISMATCH",
            Self::VerifierProfileMismatch => "VERIFIER_PROFILE_MISMATCH",
            Self::DomainMismatch => "DOMAIN_MISMATCH",
            Self::CoverageContentMismatch => "COVERAGE_CONTENT_MISMATCH",
            Self::AudienceOrScopeMismatch { .. } => "AUDIENCE_OR_SCOPE_MISMATCH",
            Self::InstantiatedRequirementMismatch => "INSTANTIATED_REQUIREMENT_MISMATCH",
            Self::TrustSnapshotMismatch => "TRUST_SNAPSHOT_MISMATCH",
            Self::AuthorityRevoked { .. } => "AUTHORITY_REVOKED",
            Self::KeyRevoked { .. } => "KEY_REVOKED",
            Self::SelfAuthorizedKeyForbidden => "SELF_AUTHORIZED_KEY_FORBIDDEN",
            Self::UntrustedSigningKey { .. } => "UNTRUSTED_SIGNING_KEY",
            Self::IssuerScopeViolation { .. } => "ISSUER_SCOPE_VIOLATION",
            Self::AuthorityKindProofMismatch => "AUTHORITY_KIND_PROOF_MISMATCH",
            Self::InvalidAttestation { .. } => "INVALID_ATTESTATION",
            Self::ReconstructionFailed { .. } => "RECONSTRUCTION_FAILED",
            Self::ManifestClaimMismatch { .. } => "MANIFEST_CLAIM_MISMATCH",
        }
    }
}

/// Private proof token representing a coverage witness that passed every authority,
/// trust-snapshot, expiry, content, and complete-subject binding check (`F05`: `EF04`).
///
/// All fields are private and no public constructor or `Deserialize` implementation exists.
/// Downstream admission/containment code (`F06`, `F07`) can trust a `CheckedWitness`
/// exclusively because it can only be minted by [`verify_coverage_witness`] or
/// [`verify_manifest_witness`].
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct CheckedWitness {
    witness: CoverageWitness,
    witness_digest: String,
    catalog_pair: PinnedCatalogPair,
    audience: String,
    temporal_axis: Option<TemporalAxis>,
    trust_snapshot_digest: String,
    verified_at: UtcTimestamp,
    proof_digest: String,
}

impl CheckedWitness {
    /// Private constructor reachable exclusively within this admission module.
    #[expect(
        clippy::too_many_arguments,
        reason = "private checked-witness constructor grouping immutable verified fields"
    )]
    fn new_checked(
        witness: CoverageWitness,
        witness_digest: String,
        catalog_pair: PinnedCatalogPair,
        audience: String,
        temporal_axis: Option<TemporalAxis>,
        trust_snapshot_digest: String,
        verified_at: UtcTimestamp,
        proof_digest: String,
    ) -> Self {
        Self {
            witness,
            witness_digest,
            catalog_pair,
            audience,
            temporal_axis,
            trust_snapshot_digest,
            verified_at,
            proof_digest,
        }
    }

    /// Borrows the canonicalized [`CoverageWitness`] record.
    #[must_use]
    pub const fn witness(&self) -> &CoverageWitness {
        &self.witness
    }

    /// Returns the verified lowercase 64-hex `ken.coverage-witness/v1` digest.
    #[must_use]
    pub fn witness_digest(&self) -> &str {
        &self.witness_digest
    }

    /// Returns the complete verified [`EvidenceSubject`].
    #[must_use]
    pub const fn subject(&self) -> &EvidenceSubject {
        &self.witness.subject
    }

    /// Returns the pinned base + companion catalog digest pair bound by this witness.
    #[must_use]
    pub const fn catalog_pair(&self) -> &PinnedCatalogPair {
        &self.catalog_pair
    }

    /// Returns the verified audience bound by authority scope and proof.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Returns the verified temporal axis, if any.
    #[must_use]
    pub const fn temporal_axis(&self) -> Option<&TemporalAxis> {
        self.temporal_axis.as_ref()
    }

    /// Returns the canonical digest of the pinned [`TrustSnapshot`] used for verification.
    #[must_use]
    pub fn trust_snapshot_digest(&self) -> &str {
        &self.trust_snapshot_digest
    }

    /// Returns how completeness was established (`Reconstructed` or `Attested`).
    #[must_use]
    pub const fn authority_kind(&self) -> AuthorityKind {
        self.witness.authority_ref.authority_kind
    }

    /// Returns the verified issuer identifier.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.witness.authority_ref.issuer_id
    }

    /// Returns the verified verifier profile identifier.
    #[must_use]
    pub fn verifier_profile_id(&self) -> &str {
        &self.witness.authority_ref.verifier_profile_id
    }

    /// Returns the explicit UTC timestamp at which verification succeeded.
    #[must_use]
    pub const fn verified_at(&self) -> UtcTimestamp {
        self.verified_at
    }

    /// Returns the canonical digest of the verified attestation payload or reconstruction receipt.
    #[must_use]
    pub fn proof_digest(&self) -> &str {
        &self.proof_digest
    }

    /// Returns the canonical sorted slice of covered content digests.
    #[must_use]
    pub fn covered_content_digests(&self) -> &[String] {
        &self.witness.covered_content_digests
    }

    /// Builds an `Established` [`DecisionObligation`] referencing this verified witness digest.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if `obligation_id` is empty or `requirement_id` is not 64-hex.
    pub fn to_decision_obligation(
        &self,
        obligation_id: &str,
        requirement_id: &str,
    ) -> Result<DecisionObligation, EvidenceError> {
        crate::evidence::subject::validate_identifier(
            obligation_id,
            "obligationId",
            &EvidenceLimits::DEFAULT,
        )?;
        crate::evidence::subject::validate_digest_hex(requirement_id, "requirementId")?;
        let reason_code = match self.authority_kind() {
            AuthorityKind::Reconstructed => "OK_RECONSTRUCTED",
            AuthorityKind::Attested => "OK_ATTESTED",
        };
        Ok(DecisionObligation {
            obligation_id: obligation_id.to_owned(),
            requirement_id: requirement_id.to_owned(),
            status: CoverageDecisionStatus::Established,
            reason_code: reason_code.to_owned(),
            accepted_witness_digests: vec![self.witness_digest.clone()],
        })
    }
}

/// Outcome of verifying a [`CoverageWitness`] in the admission layer (`RFC 10 §2 & §4`).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub enum WitnessVerificationOutcome {
    /// Witness passed all structural, binding, trust-scope, expiry, and proof checks.
    Established(Box<CheckedWitness>),
    /// Witness could not establish coverage due to unknown authority, missing proof,
    /// unavailable history/freshness, or stale validity horizon.
    RequiresEvidence {
        /// Ordered non-empty list of gap reasons.
        reasons: Vec<WitnessGapReason>,
    },
    /// Witness is known invalid, malformed, tampered, revoked, out-of-scope, or mismatched.
    Rejected {
        /// Ordered non-empty list of rejection reasons.
        reasons: Vec<WitnessRejectionReason>,
    },
}

impl WitnessVerificationOutcome {
    /// Maps this outcome to the RFC 10 [`CoverageDecisionStatus`] vocabulary.
    #[must_use]
    pub const fn status(&self) -> CoverageDecisionStatus {
        match self {
            Self::Established(_) => CoverageDecisionStatus::Established,
            Self::RequiresEvidence { .. } => CoverageDecisionStatus::RequiresEvidence,
            Self::Rejected { .. } => CoverageDecisionStatus::Rejected,
        }
    }

    /// Returns the [`CheckedWitness`] iff verification succeeded.
    #[must_use]
    pub fn as_established(&self) -> Option<&CheckedWitness> {
        match self {
            Self::Established(checked) => Some(checked.as_ref()),
            Self::RequiresEvidence { .. } | Self::Rejected { .. } => None,
        }
    }

    /// Returns `true` iff verification succeeded.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        matches!(self, Self::Established(_))
    }

    /// Returns the stable machine-readable reason codes for this outcome.
    #[must_use]
    pub fn reason_codes(&self) -> Vec<&'static str> {
        match self {
            Self::Established(checked) => match checked.authority_kind() {
                AuthorityKind::Reconstructed => vec!["OK_RECONSTRUCTED"],
                AuthorityKind::Attested => vec!["OK_ATTESTED"],
            },
            Self::RequiresEvidence { reasons } => {
                reasons.iter().map(WitnessGapReason::reason_code).collect()
            }
            Self::Rejected { reasons } => reasons
                .iter()
                .map(WitnessRejectionReason::reason_code)
                .collect(),
        }
    }
}

struct PreparedVerification {
    canonical_witness: CoverageWitness,
    witness_digest: String,
    snapshot: TrustSnapshot,
    snapshot_digest: String,
}

fn prepare_verification(
    request: &VerificationRequest<'_>,
) -> Result<PreparedVerification, WitnessRejectionReason> {
    validate_coverage_witness(request.witness, request.limits).map_err(|err| {
        WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        }
    })?;
    let snapshot =
        validate_trust_snapshot(request.trust_snapshot, request.limits).map_err(|err| {
            WitnessRejectionReason::MalformedInput {
                detail: err.to_string(),
            }
        })?;
    let snapshot_digest = trust_snapshot_digest_hex(&snapshot).map_err(|err| {
        WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        }
    })?;
    let witness_digest = witness_digest_hex(request.witness).map_err(|err| {
        WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        }
    })?;
    let canonical_witness = canonicalize_witness_for_binding(request.witness, request.limits)
        .map_err(|err| WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        })?;
    Ok(PreparedVerification {
        canonical_witness,
        witness_digest,
        snapshot,
        snapshot_digest,
    })
}

/// Verifies a [`CoverageWitness`] against a pinned [`TrustSnapshot`], exact
/// [`ExpectedWitnessBinding`], and [`EvidenceVerifier`] adapter (`F05`: `EF04`).
///
/// Enforces strict `Rejected`-over-`RequiresEvidence` precedence: any structural,
/// subject, catalog-pair, temporal-axis, profile, audience, content, revocation,
/// issuer-scope, or cryptographic failure yields [`WitnessVerificationOutcome::Rejected`].
/// Unknown authorities, missing proofs (including nonempty verifier names alone),
/// unavailable history/freshness, and expired/not-yet-valid horizons yield
/// [`WitnessVerificationOutcome::RequiresEvidence`].
pub fn verify_coverage_witness(
    request: &VerificationRequest<'_>,
    verifier: &dyn EvidenceVerifier,
) -> WitnessVerificationOutcome {
    verify_coverage_witness_inner(request, verifier, false)
}

fn verify_coverage_witness_inner(
    request: &VerificationRequest<'_>,
    verifier: &dyn EvidenceVerifier,
    manifest_segment_axis_verified: bool,
) -> WitnessVerificationOutcome {
    let prepared = match prepare_verification(request) {
        Ok(p) => p,
        Err(reason) => {
            return WitnessVerificationOutcome::Rejected {
                reasons: vec![reason],
            };
        }
    };
    let mut rejections = Vec::new();
    let mut gaps = Vec::new();

    check_witness_check_result(
        prepared.canonical_witness.check_result,
        &mut rejections,
        &mut gaps,
    );
    let witness_window = parse_witness_window(&prepared.canonical_witness, &mut rejections);
    check_subject_and_catalog_pair(
        &prepared.canonical_witness,
        request.expected,
        &mut rejections,
    );
    check_target_bindings(
        &prepared.canonical_witness,
        request.expected,
        request.limits,
        manifest_segment_axis_verified,
        &mut rejections,
    );
    check_trust_snapshot_binding(
        &prepared.canonical_witness,
        &prepared.snapshot,
        &prepared.snapshot_digest,
        &mut rejections,
        &mut gaps,
    );
    check_proof_structural_rules(
        &prepared.canonical_witness,
        request.expected,
        request.proof,
        &prepared.snapshot,
        request.limits,
        &mut rejections,
    );

    let authority = resolve_authority(
        &prepared.canonical_witness,
        request.expected,
        &prepared.snapshot,
        &mut rejections,
        &mut gaps,
    );
    if !rejections.is_empty() {
        return WitnessVerificationOutcome::Rejected {
            reasons: rejections,
        };
    }

    let proof_digest = run_adapter_verification(
        &prepared.canonical_witness,
        &prepared.witness_digest,
        &prepared.snapshot_digest,
        request.expected,
        request.proof,
        authority,
        verifier,
        &mut rejections,
        &mut gaps,
    );
    if !rejections.is_empty() {
        return WitnessVerificationOutcome::Rejected {
            reasons: rejections,
        };
    }

    check_freshness_and_horizons(
        &prepared.snapshot,
        authority,
        witness_window,
        request.evaluation_time,
        request.live_revocation_verified,
        &mut gaps,
    );
    if !gaps.is_empty() {
        return WitnessVerificationOutcome::RequiresEvidence { reasons: gaps };
    }

    let Some(proof_digest) = proof_digest else {
        return WitnessVerificationOutcome::RequiresEvidence {
            reasons: vec![WitnessGapReason::MissingVerificationEvidence],
        };
    };

    WitnessVerificationOutcome::Established(Box::new(CheckedWitness::new_checked(
        prepared.canonical_witness,
        prepared.witness_digest,
        request.expected.catalog_pair.clone(),
        request.expected.audience.clone(),
        request.expected.temporal_axis.clone(),
        prepared.snapshot_digest,
        request.evaluation_time,
        proof_digest,
    )))
}

fn resolve_authority<'a>(
    witness: &CoverageWitness,
    expected: &ExpectedWitnessBinding,
    snapshot: &'a TrustSnapshot,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) -> Option<&'a TrustedAuthority> {
    let issuer_id = witness.authority_ref.issuer_id.as_str();
    if snapshot.is_issuer_revoked(issuer_id) {
        rejections.push(WitnessRejectionReason::AuthorityRevoked {
            issuer_id: issuer_id.to_owned(),
        });
        None
    } else if let Some(auth) = snapshot.authority(issuer_id) {
        check_issuer_scope(witness, expected, auth, rejections);
        Some(auth)
    } else {
        gaps.push(WitnessGapReason::UnknownAuthority {
            issuer_id: issuer_id.to_owned(),
        });
        None
    }
}

/// Verifies a [`CoverageWitness`] bound to a specific claim and segment descriptor
/// inside a [`CoverageManifest`] (`RFC 10 §2`).
pub fn verify_manifest_witness(
    request: &ManifestVerificationRequest<'_>,
    verifier: &dyn EvidenceVerifier,
) -> WitnessVerificationOutcome {
    if let Err(err) = validate_coverage_manifest(request.manifest, request.witness_request.limits) {
        return WitnessVerificationOutcome::Rejected {
            reasons: vec![WitnessRejectionReason::MalformedInput {
                detail: err.to_string(),
            }],
        };
    }

    let Some(claim) = request
        .manifest
        .coverage_claims
        .iter()
        .find(|c| c.claim_id == request.claim_id)
    else {
        return WitnessVerificationOutcome::Rejected {
            reasons: vec![WitnessRejectionReason::ManifestClaimMismatch {
                detail: format!("claim {:?} not found in manifest", request.claim_id),
            }],
        };
    };

    let Some(segment) = request
        .manifest
        .segments
        .iter()
        .find(|s| s.segment_id == claim.segment_id)
    else {
        return WitnessVerificationOutcome::Rejected {
            reasons: vec![WitnessRejectionReason::ManifestClaimMismatch {
                detail: format!("segment {:?} not found in manifest", claim.segment_id),
            }],
        };
    };

    let mut rejections = Vec::new();
    let mut gaps = Vec::new();
    let witness = request.witness_request.witness;

    if request.manifest.subject != witness.subject {
        rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
            detail: "manifest subject disagrees with witness subject".to_owned(),
        });
    }
    if request.manifest.verifier_profile_id != witness.authority_ref.verifier_profile_id {
        rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
            detail: "manifest verifierProfileId disagrees with witness".to_owned(),
        });
    }
    check_segment_matches_witness(
        segment,
        witness,
        request.witness_request.expected,
        request.witness_request.limits,
        &mut rejections,
        &mut gaps,
    );

    if claim.establishment_kind == EstablishmentKind::Unestablished {
        gaps.push(WitnessGapReason::UnestablishedManifestClaim {
            claim_id: claim.claim_id.clone(),
        });
        if claim.witness_digest.is_some() {
            check_manifest_witness_digest(claim, witness, &mut rejections);
        }
    } else {
        check_manifest_claim_binding(claim, witness, &mut rejections);
    }

    if !rejections.is_empty() {
        return WitnessVerificationOutcome::Rejected {
            reasons: rejections,
        };
    }

    apply_manifest_gaps(
        verify_coverage_witness_inner(&request.witness_request, verifier, true),
        gaps,
    )
}

fn check_manifest_claim_binding(
    claim: &crate::evidence::CoverageClaim,
    witness: &CoverageWitness,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    let expected_auth_kind = match claim.establishment_kind {
        EstablishmentKind::Reconstructed => AuthorityKind::Reconstructed,
        EstablishmentKind::Attested => AuthorityKind::Attested,
        EstablishmentKind::Unestablished => return,
    };
    if witness.authority_ref.authority_kind != expected_auth_kind {
        rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
            detail: "manifest claim establishmentKind disagrees with witness authorityKind"
                .to_owned(),
        });
    }
    check_manifest_witness_digest(claim, witness, rejections);
}

fn check_manifest_witness_digest(
    claim: &crate::evidence::CoverageClaim,
    witness: &CoverageWitness,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    match witness_digest_hex(witness) {
        Ok(computed) => {
            if claim.witness_digest.as_deref() != Some(computed.as_str()) {
                rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
                    detail: "manifest claim witnessDigest disagrees with witness record".to_owned(),
                });
            }
        }
        Err(err) => rejections.push(WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        }),
    }
}

fn apply_manifest_gaps(
    outcome: WitnessVerificationOutcome,
    gaps: Vec<WitnessGapReason>,
) -> WitnessVerificationOutcome {
    match outcome {
        WitnessVerificationOutcome::Rejected { reasons } => {
            WitnessVerificationOutcome::Rejected { reasons }
        }
        WitnessVerificationOutcome::RequiresEvidence { mut reasons } => {
            reasons.extend(gaps);
            WitnessVerificationOutcome::RequiresEvidence { reasons }
        }
        WitnessVerificationOutcome::Established(checked) => {
            if gaps.is_empty() {
                WitnessVerificationOutcome::Established(checked)
            } else {
                WitnessVerificationOutcome::RequiresEvidence { reasons: gaps }
            }
        }
    }
}

fn check_segment_matches_witness(
    segment: &crate::evidence::SegmentDescriptor,
    witness: &CoverageWitness,
    expected: &ExpectedWitnessBinding,
    limits: &EvidenceLimits,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) {
    if segment.layer != witness.layer {
        rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
            detail: "segment layer disagrees with witness layer".to_owned(),
        });
    }
    if segment.relation != witness.relation {
        rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
            detail: "segment relation disagrees with witness relation".to_owned(),
        });
    }
    if segment.completeness_kind != witness.claim_kind {
        rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
            detail: "segment completenessKind disagrees with witness claimKind".to_owned(),
        });
    }
    if segment.temporal_axis != expected.temporal_axis {
        rejections.push(WitnessRejectionReason::TemporalAxisMismatch {
            detail: "segment temporalAxis disagrees with expected temporalAxis",
        });
    }
    if segment.temporal_axis.as_ref().map(|a| a.temporal_role) != witness.domain.temporal_role {
        rejections.push(WitnessRejectionReason::TemporalAxisMismatch {
            detail: "segment temporalAxis role disagrees with witness domain temporalRole",
        });
    }

    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    match (
        canonicalize_domain(&segment.domain, "segment.domain", limits, &mut budget),
        canonicalize_domain(&witness.domain, "witness.domain", limits, &mut budget),
    ) {
        (Ok(seg_dom), Ok(wit_dom)) if seg_dom != wit_dom => {
            rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
                detail: "segment domain disagrees with witness domain".to_owned(),
            });
        }
        (Err(err), _) | (_, Err(err)) => {
            rejections.push(WitnessRejectionReason::MalformedInput {
                detail: err.to_string(),
            });
        }
        _ => {}
    }

    match &segment.content_ref {
        ContentRef::Local { content_digest, .. } => {
            if !witness.covered_content_digests.contains(content_digest) {
                rejections.push(WitnessRejectionReason::CoverageContentMismatch);
            }
        }
        ContentRef::ExternalUnresolved { .. } => {
            if witness.authority_ref.authority_kind == AuthorityKind::Reconstructed {
                rejections.push(WitnessRejectionReason::ManifestClaimMismatch {
                    detail: "unresolved external segment cannot back reconstructed witness"
                        .to_owned(),
                });
            } else {
                gaps.push(WitnessGapReason::HistoryUnavailable {
                    detail:
                        "unresolved external segment reference cannot supply an offline witness"
                            .to_owned(),
                });
            }
        }
    }
}

fn canonicalize_witness_for_binding(
    witness: &CoverageWitness,
    limits: &EvidenceLimits,
) -> Result<CoverageWitness, EvidenceError> {
    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    let domain = canonicalize_domain(&witness.domain, "$.domain", limits, &mut budget)?;
    let covered_content_digests = canonicalize_digest_set(
        &witness.covered_content_digests,
        "contentDigest",
        "$.coveredContentDigests",
        true,
        limits.max_segments,
        &mut budget,
    )?;
    let mut normalized = witness.clone();
    normalized.domain = domain;
    normalized.covered_content_digests = covered_content_digests;
    Ok(normalized)
}

fn check_witness_check_result(
    result: WitnessCheckResult,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) {
    match result {
        WitnessCheckResult::Verified => {}
        WitnessCheckResult::Failed => rejections.push(WitnessRejectionReason::WitnessCheckFailed),
        WitnessCheckResult::Indeterminate => {
            gaps.push(WitnessGapReason::WitnessCheckIndeterminate);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ParsedWitnessWindow {
    valid_from: Option<UtcTimestamp>,
    valid_until: Option<UtcTimestamp>,
}

fn parse_witness_window(
    witness: &CoverageWitness,
    rejections: &mut Vec<WitnessRejectionReason>,
) -> ParsedWitnessWindow {
    let valid_from = match witness.authority_ref.valid_from.as_deref() {
        Some(raw) => match UtcTimestamp::parse_in_context(raw, "$.authorityRef.validFrom") {
            Ok(ts) => Some(ts),
            Err(err) => {
                rejections.push(WitnessRejectionReason::MalformedInput {
                    detail: err.to_string(),
                });
                None
            }
        },
        None => None,
    };
    let valid_until = match witness.authority_ref.valid_until.as_deref() {
        Some(raw) => match UtcTimestamp::parse_in_context(raw, "$.authorityRef.validUntil") {
            Ok(ts) => Some(ts),
            Err(err) => {
                rejections.push(WitnessRejectionReason::MalformedInput {
                    detail: err.to_string(),
                });
                None
            }
        },
        None => None,
    };
    if let (Some(from), Some(until)) = (valid_from, valid_until)
        && let Err(err) = ValidityWindow::new(from, until, "$.authorityRef")
    {
        rejections.push(WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        });
    }
    ParsedWitnessWindow {
        valid_from,
        valid_until,
    }
}

fn check_subject_and_catalog_pair(
    witness: &CoverageWitness,
    expected: &ExpectedWitnessBinding,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    let ws = &witness.subject;
    let es = &expected.subject;

    let checks: [(&'static str, bool); 10] = [
        ("providerKind", ws.provider_kind == es.provider_kind),
        ("namespace", ws.namespace == es.namespace),
        (
            "nativeCutDigest",
            ws.native_cut_digest == es.native_cut_digest,
        ),
        (
            "resolverVersion",
            ws.resolver_version == es.resolver_version,
        ),
        ("catalogDigest", ws.catalog_digest == es.catalog_digest),
        (
            "evidenceCatalogDigest",
            ws.evidence_catalog_digest == es.evidence_catalog_digest,
        ),
        (
            "numericProfileId",
            ws.numeric_profile_id == es.numeric_profile_id,
        ),
        (
            "numericProfileDigest",
            ws.numeric_profile_digest == es.numeric_profile_digest,
        ),
        (
            "executionProfile",
            ws.execution_profile == es.execution_profile,
        ),
        ("scopeDigest", ws.scope_digest == es.scope_digest),
    ];
    for (field, matches) in checks {
        if !matches {
            rejections.push(WitnessRejectionReason::SubjectBindingMismatch { field });
        }
    }

    if ws.catalog_digest != expected.catalog_pair.base_catalog_digest() {
        rejections.push(WitnessRejectionReason::CatalogPairMismatch { part: "base" });
    }
    if ws.evidence_catalog_digest.as_deref()
        != Some(expected.catalog_pair.evidence_catalog_digest())
    {
        rejections.push(WitnessRejectionReason::CatalogPairMismatch { part: "companion" });
    }

    if let Some(scope_binding) = &expected.scope_binding {
        if scope_binding.audience() != expected.audience {
            rejections.push(WitnessRejectionReason::AudienceOrScopeMismatch {
                detail: "expected audience disagrees with expected scopeBinding audience",
            });
        }
        if ws.scope_digest != scope_binding.scope_digest() {
            rejections.push(WitnessRejectionReason::AudienceOrScopeMismatch {
                detail: "witness scopeDigest disagrees with canonical scopeBinding digest",
            });
        }
    }
}

fn check_target_bindings(
    witness: &CoverageWitness,
    expected: &ExpectedWitnessBinding,
    limits: &EvidenceLimits,
    manifest_segment_axis_verified: bool,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    if witness.layer != expected.layer {
        rejections.push(WitnessRejectionReason::LayerMismatch);
    }
    if witness.relation != expected.relation {
        rejections.push(WitnessRejectionReason::RelationMismatch);
    }
    if witness.claim_kind != expected.claim_kind {
        rejections.push(WitnessRejectionReason::ClaimKindMismatch);
    }
    if witness.authority_ref.verifier_profile_id != expected.verifier_profile_id {
        rejections.push(WitnessRejectionReason::VerifierProfileMismatch);
    }

    check_temporal_axis_binding(
        witness,
        expected.temporal_axis.as_ref(),
        manifest_segment_axis_verified,
        rejections,
    );

    if let Some(expected_domain) = &expected.domain {
        let mut budget = SortWorkBudget::new(limits.max_sort_work);
        match canonicalize_domain(expected_domain, "expected.domain", limits, &mut budget) {
            Ok(canonical_expected) => {
                if witness.domain != canonical_expected {
                    rejections.push(WitnessRejectionReason::DomainMismatch);
                }
            }
            Err(err) => rejections.push(WitnessRejectionReason::MalformedInput {
                detail: err.to_string(),
            }),
        }
    }

    let mut budget = SortWorkBudget::new(limits.max_sort_work);
    match canonicalize_digest_set(
        &expected.covered_content_digests,
        "contentDigest",
        "expected.coveredContentDigests",
        true,
        limits.max_segments,
        &mut budget,
    ) {
        Ok(expected_digests) => {
            if witness.covered_content_digests != expected_digests {
                rejections.push(WitnessRejectionReason::CoverageContentMismatch);
            }
        }
        Err(err) => rejections.push(WitnessRejectionReason::MalformedInput {
            detail: err.to_string(),
        }),
    }

    if expected.instantiated_requirement_digest.is_some()
        && witness.instantiated_requirement_digest != expected.instantiated_requirement_digest
    {
        rejections.push(WitnessRejectionReason::InstantiatedRequirementMismatch);
    }
    if expected.derivation_digest.is_some()
        && witness.derivation_digest != expected.derivation_digest
    {
        rejections.push(WitnessRejectionReason::InstantiatedRequirementMismatch);
    }
}

fn check_temporal_axis_binding(
    witness: &CoverageWitness,
    expected_axis: Option<&TemporalAxis>,
    manifest_segment_axis_verified: bool,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    match expected_axis {
        Some(axis) => {
            if witness.domain.temporal_role != Some(axis.temporal_role) {
                rejections.push(WitnessRejectionReason::TemporalAxisMismatch {
                    detail: "witness domain temporalRole disagrees with expected temporal axis",
                });
            }
            let has_axis_interval = witness
                .domain
                .intervals
                .iter()
                .any(|iv| iv.field_id == axis.field_id);
            if !witness.domain.intervals.is_empty() && !has_axis_interval {
                rejections.push(WitnessRejectionReason::TemporalAxisMismatch {
                    detail: "witness interval field disagrees with expected temporal axis fieldId",
                });
                return;
            }
            let axis_bound_in_domain = has_axis_interval
                || witness
                    .domain
                    .equalities
                    .iter()
                    .any(|eq| eq.field_id == axis.field_id)
                || witness
                    .domain
                    .key_sets
                    .iter()
                    .any(|ks| ks.field_id == axis.field_id)
                || witness
                    .domain
                    .null_constraints
                    .iter()
                    .any(|nc| nc.field_id == axis.field_id);
            if !axis_bound_in_domain && !manifest_segment_axis_verified {
                rejections.push(WitnessRejectionReason::TemporalAxisMismatch {
                    detail: "witness domain does not bind expected temporal axis fieldId",
                });
            }
        }
        None => {
            if witness.domain.temporal_role.is_some() {
                rejections.push(WitnessRejectionReason::TemporalAxisMismatch {
                    detail: "witness declared temporalRole when no temporal axis was expected",
                });
            }
        }
    }
}

fn check_trust_snapshot_binding(
    witness: &CoverageWitness,
    snapshot: &TrustSnapshot,
    snapshot_digest: &str,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) {
    match witness.authority_ref.trust_snapshot_digest.as_deref() {
        Some(claimed) if claimed != snapshot_digest => {
            rejections.push(WitnessRejectionReason::TrustSnapshotMismatch);
        }
        None if snapshot.require_pinned_snapshot_digest => {
            gaps.push(WitnessGapReason::MissingTrustSnapshotBinding);
        }
        _ => {}
    }
}

fn check_proof_structural_rules(
    witness: &CoverageWitness,
    expected: &ExpectedWitnessBinding,
    proof: &WitnessProof,
    snapshot: &TrustSnapshot,
    limits: &EvidenceLimits,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    for sig in &witness.signatures {
        if snapshot.is_key_revoked(&sig.key_id) {
            rejections.push(WitnessRejectionReason::KeyRevoked {
                key_id: sig.key_id.clone(),
            });
        }
    }

    match proof {
        WitnessProof::None | WitnessProof::HistoryUnavailable { .. } => {}
        WitnessProof::Attestation(att) => {
            if witness.authority_ref.authority_kind != AuthorityKind::Attested {
                rejections.push(WitnessRejectionReason::AuthorityKindProofMismatch);
            }
            if att.embedded_key_material.is_some() {
                rejections.push(WitnessRejectionReason::SelfAuthorizedKeyForbidden);
            }
            if snapshot.is_key_revoked(&att.key_id) {
                rejections.push(WitnessRejectionReason::KeyRevoked {
                    key_id: att.key_id.clone(),
                });
            }
            if att.bound_audience != expected.audience {
                rejections.push(WitnessRejectionReason::AudienceOrScopeMismatch {
                    detail: "attestation boundAudience disagrees with expected audience",
                });
            }
            if let Err(detail) = validate_attestation_proof_structure(att, limits) {
                rejections.push(WitnessRejectionReason::MalformedInput { detail });
            }
        }
        WitnessProof::LocalReconstruction(rec) => {
            if witness.authority_ref.authority_kind != AuthorityKind::Reconstructed {
                rejections.push(WitnessRejectionReason::AuthorityKindProofMismatch);
            }
            if rec.bound_audience != expected.audience {
                rejections.push(WitnessRejectionReason::AudienceOrScopeMismatch {
                    detail: "reconstruction boundAudience disagrees with expected audience",
                });
            }
            let mut budget = SortWorkBudget::new(limits.max_sort_work);
            if let Err(detail) =
                validate_reconstruction_proof_structure(witness, rec, limits, &mut budget)
            {
                rejections.push(WitnessRejectionReason::MalformedInput { detail });
            }
        }
    }
}

fn check_issuer_scope(
    witness: &CoverageWitness,
    expected: &ExpectedWitnessBinding,
    authority: &TrustedAuthority,
    rejections: &mut Vec<WitnessRejectionReason>,
) {
    let scope = &authority.scope;
    let issuer = authority.issuer_id.as_str();
    let mut push = |dimension: &'static str| {
        rejections.push(WitnessRejectionReason::IssuerScopeViolation {
            issuer_id: issuer.to_owned(),
            dimension,
        });
    };

    if !scope
        .allowed_authority_kinds
        .contains(&witness.authority_ref.authority_kind)
    {
        push("authorityKind");
    }
    if !scope
        .allowed_verifier_profiles
        .contains(&witness.authority_ref.verifier_profile_id)
    {
        push("verifierProfileId");
    }
    if !scope
        .allowed_providers
        .contains(&witness.subject.provider_kind)
    {
        push("providerKind");
    }
    if !scope
        .allowed_namespaces
        .contains(&witness.subject.namespace)
    {
        push("namespace");
    }
    if !scope.allowed_audiences.contains(&expected.audience) {
        push("audience");
    }
    if !scope.allowed_layers.contains(&witness.layer) {
        push("layer");
    }
    if !scope.allowed_relations.contains(&witness.relation) {
        push("relation");
    }
    if !scope.allowed_claim_kinds.contains(&witness.claim_kind) {
        push("claimKind");
    }
    if !scope.allowed_scope_digests.is_empty()
        && !scope
            .allowed_scope_digests
            .contains(&witness.subject.scope_digest)
    {
        push("scopeDigest");
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal adapter dispatch passes validated immutable verification context"
)]
fn run_adapter_verification(
    witness: &CoverageWitness,
    witness_digest: &str,
    snapshot_digest: &str,
    expected: &ExpectedWitnessBinding,
    proof: &WitnessProof,
    authority: Option<&TrustedAuthority>,
    verifier: &dyn EvidenceVerifier,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) -> Option<String> {
    let Some(authority) = authority else {
        // Unknown authority already recorded in gaps; never invoke the cryptographic adapter.
        return None;
    };

    match proof {
        WitnessProof::None => {
            gaps.push(WitnessGapReason::MissingVerificationEvidence);
            None
        }
        WitnessProof::HistoryUnavailable { detail } => {
            gaps.push(WitnessGapReason::HistoryUnavailable {
                detail: detail.clone(),
            });
            None
        }
        WitnessProof::Attestation(att) => verify_attestation_with_adapter(
            witness,
            witness_digest,
            snapshot_digest,
            expected,
            att,
            authority,
            verifier,
            rejections,
            gaps,
        ),
        WitnessProof::LocalReconstruction(rec) => verify_reconstruction_with_adapter(
            witness,
            witness_digest,
            snapshot_digest,
            expected,
            rec,
            verifier,
            rejections,
            gaps,
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal attestation verification passes validated context without allocating wrapper"
)]
fn verify_attestation_with_adapter(
    witness: &CoverageWitness,
    witness_digest: &str,
    snapshot_digest: &str,
    expected: &ExpectedWitnessBinding,
    proof: &AttestationProof,
    authority: &TrustedAuthority,
    verifier: &dyn EvidenceVerifier,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) -> Option<String> {
    let Some(trusted_key) = authority.pinned_key(&proof.key_id) else {
        rejections.push(WitnessRejectionReason::UntrustedSigningKey {
            issuer_id: authority.issuer_id.clone(),
            key_id: proof.key_id.clone(),
        });
        return None;
    };
    if trusted_key.status == KeyStatus::Revoked {
        rejections.push(WitnessRejectionReason::KeyRevoked {
            key_id: proof.key_id.clone(),
        });
        return None;
    }

    let ctx = AttestationContext {
        witness,
        witness_digest,
        trust_snapshot_digest: snapshot_digest,
        trusted_key,
        expected_audience: &expected.audience,
    };
    match verifier.verify_attestation(&ctx, proof) {
        AdapterVerdict::Authenticated { proof_digest } => Some(proof_digest),
        AdapterVerdict::Invalid { detail } => {
            rejections.push(WitnessRejectionReason::InvalidAttestation { detail });
            None
        }
        AdapterVerdict::Unavailable { detail } => {
            gaps.push(WitnessGapReason::HistoryUnavailable { detail });
            None
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal reconstruction verification passes validated context without allocating wrapper"
)]
fn verify_reconstruction_with_adapter(
    witness: &CoverageWitness,
    witness_digest: &str,
    snapshot_digest: &str,
    expected: &ExpectedWitnessBinding,
    proof: &ReconstructionProof,
    verifier: &dyn EvidenceVerifier,
    rejections: &mut Vec<WitnessRejectionReason>,
    gaps: &mut Vec<WitnessGapReason>,
) -> Option<String> {
    let ctx = ReconstructionContext {
        witness,
        witness_digest,
        trust_snapshot_digest: snapshot_digest,
        expected_audience: &expected.audience,
    };
    match verifier.verify_reconstruction(&ctx, proof) {
        AdapterVerdict::Authenticated { proof_digest } => Some(proof_digest),
        AdapterVerdict::Invalid { detail } => {
            rejections.push(WitnessRejectionReason::ReconstructionFailed { detail });
            None
        }
        AdapterVerdict::Unavailable { detail } => {
            gaps.push(WitnessGapReason::HistoryUnavailable { detail });
            None
        }
    }
}

fn check_freshness_and_horizons(
    snapshot: &TrustSnapshot,
    authority: Option<&TrustedAuthority>,
    witness_window: ParsedWitnessWindow,
    evaluation_time: UtcTimestamp,
    live_revocation_verified: bool,
    gaps: &mut Vec<WitnessGapReason>,
) {
    if snapshot.freshness_policy == FreshnessPolicy::RequireLiveRevocation
        && !live_revocation_verified
    {
        gaps.push(WitnessGapReason::FreshnessUnavailable);
    }

    if let Ok(snap_window) = snapshot.validity_window() {
        let status = snap_window.status_at(evaluation_time);
        if status != WindowStatus::Active {
            gaps.push(WitnessGapReason::StaleTrustSnapshot { status });
        }
    }

    if let Some(auth) = authority {
        if let Some(raw_from) = auth.valid_from.as_deref()
            && let Ok(from) = UtcTimestamp::parse(raw_from)
            && evaluation_time < from
        {
            gaps.push(WitnessGapReason::StaleAuthority {
                issuer_id: auth.issuer_id.clone(),
                status: WindowStatus::NotYetValid,
            });
        }
        if let Some(raw_until) = auth.valid_until.as_deref()
            && let Ok(until) = UtcTimestamp::parse(raw_until)
            && evaluation_time >= until
        {
            gaps.push(WitnessGapReason::StaleAuthority {
                issuer_id: auth.issuer_id.clone(),
                status: WindowStatus::Expired,
            });
        }
    }

    if snapshot.require_witness_expiry && witness_window.valid_until.is_none() {
        gaps.push(WitnessGapReason::MissingWitnessExpiry);
    }
    if let Some(from) = witness_window.valid_from
        && evaluation_time < from
    {
        gaps.push(WitnessGapReason::WitnessNotYetValid);
    }
    if let Some(until) = witness_window.valid_until
        && evaluation_time >= until
    {
        gaps.push(WitnessGapReason::WitnessExpired);
    }
}
