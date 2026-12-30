//! Aligned match coverage verification, authorized evidence production, v2 join
//! admission, and pre-scan dispatch recheck (`RFC-11` §J04, `ADR-0002`, `V03`).
//!
//! This module owns:
//! - Canonical join match witness records (`ken.join-match-witness/v1`), demanded
//!   distinct non-null key set commitments (`ken.join-key-demand/v1`), local
//!   predicate bindings (`ken.join-predicate-binding/v1`), and bounded budgets
//!   ([`JoinCoverageBudget`]).
//! - Independent reconstruction of the complete filtered left population `L` and
//!   its distinct non-null join key set `K` ([`reconstruct_left_key_demand`]),
//!   never deriving demand from surviving matches.
//! - The independently authorized, budgeted evidence producer over a cut-bound
//!   [`JoinEvidenceProvider`] adapter ([`produce_join_evidence`]), executing zero
//!   right scans whenever verified complete `L` is provably empty.
//! - Pure offline v2 join admission ([`admit_join_checked`]) with zero implicit
//!   source access, verifying full or key-scoped multiplicities (including zeros),
//!   issuer trust/revocation/scope/horizons, same-timestamp cut mismatches,
//!   forward `MANY_TO_ONE` cardinality violations, and minting an unforgeable
//!   [`CheckedJoinExecutionContext`].
//! - Pre-scan dispatch rechecking ([`revalidate_join_dispatch`],
//!   [`dispatch_checked_join`]).

pub mod admit;
pub mod demand;
pub mod dispatch;
pub mod error;
pub mod producer;
pub mod provider;
pub mod record;
pub mod verifier;

pub use admit::{
    CheckedJoinAdmissionOutcome, CheckedJoinAdmissionRequest, CheckedJoinExecutionContext,
    JoinEstablishedObligation, LeftInputEvidence, REQUIRED_JOIN_OBSERVATIONS, RightMatchEvidence,
    admit_join_checked, run_if_join_checked_admitted,
};
pub use demand::{
    ReconstructedLeftDemand, eval_local_operand_filters, extract_key_tuple,
    reconstruct_left_key_demand,
};
pub use dispatch::{CheckedJoinDispatchContracts, dispatch_checked_join, revalidate_join_dispatch};
pub use error::{
    JoinCoverageError, JoinCoverageGapReason, JoinCoverageRejectionReason, JoinDispatchError,
    JoinProviderError,
};
pub use producer::{
    JoinEvidenceProducerAuth, JoinProducerRequest, JoinProducerSigningMode, ProducedJoinEvidence,
    produce_join_evidence,
};
pub use provider::{
    CountingJoinProvider, CutBoundJoinProvider, JoinEvidenceProvider, JoinProviderScanEvent,
    JoinProviderScanMode, JoinProviderScanRequest,
};
pub use record::{
    DEFAULT_MAX_DISTINCT_KEYS, DEFAULT_MAX_JOIN_SCAN_ROWS, DEFAULT_MAX_WITNESS_BYTES,
    JOIN_CHECKED_CONTEXT_DOMAIN, JOIN_DECISION_DOMAIN, JOIN_KEY_DEMAND_DOMAIN,
    JOIN_MATCH_WITNESS_DOMAIN, JOIN_PREDICATE_BINDING_DOMAIN, JoinCoverageBudget,
    JoinKeyDomainBinding, JoinKeyMultiplicity, JoinKeyScalar, JoinKeyTuple, JoinMatchCoverageMode,
    JoinMatchWitness, JoinSubjectBinding, canonical_join_match_witness_bytes,
    compute_demanded_keys_digest, compute_local_predicates_digest, decode_join_match_witness_json,
    join_match_witness_digest_hex, validate_join_match_witness,
};
pub use verifier::{
    JOIN_WITNESS_ATTESTATION_PAYLOAD_DOMAIN, JOIN_WITNESS_ATTESTATION_TAG_DOMAIN,
    JOIN_WITNESS_RECONSTRUCTION_DOMAIN, JoinMatchAttestationContext, JoinMatchInventoryRecord,
    JoinMatchReconstructionContext, JoinMatchReconstructionProof, JoinMatchWitnessProof,
    JoinWitnessVerifier, OfflineJoinWitnessVerifier,
};
