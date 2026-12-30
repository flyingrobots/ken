//! This module owns whole-candidate publisher release evaluation and private
//! `ken.release-decision/v1` record issuance across public, full, and restricted
//! outputs (`RFC 12` §2, §4–§6, `ADR 0003`, `ADR 0004`, `DC05`, `U08`).
//!
//! **Safe intermediate state:** An uncommitted [`ReleaseDecision`] carries
//! [`DeliveryAuthorityState::Uncommitted`] and confers zero delivery authority.
//! Atomic multi-domain commitment before handoff belongs to `U09`
//! (`flyingrobots/ken#114`). Neither a public receipt nor a policy override can
//! grant publication.

pub mod composition;
pub mod evaluator;
pub mod record;

pub use composition::{
    BranchValueBasis, CandidateCellComponent, CandidateCellPayload, CandidateCellRole,
    CrossCutEquivalenceProof, CrossPolicyComparisonContext, EXPOSURE_WITNESS_DOMAIN,
    PriorExposureModeling, PriorExposureWitness, ProtectedWitnessStore, RestrictedCompositionInput,
};
pub use evaluator::{
    ReleaseEvaluationOutcome, ReleaseEvaluationRequest, StagedCandidateInput, evaluate_release,
};
pub use record::{
    AuthorizationSnapshotBinding, DISCLOSURE_RULE_VERSION, DecisionPhase, DecisionReason,
    DeliveryAuthorityState, ProjectedIdentitiesBinding, RELEASE_DECISION_DOMAIN,
    RELEASE_DECISION_SUBJECT_DOMAIN, RELEASE_DECISION_VERSION, ReleaseCoverageBinding,
    ReleaseDecision, ReleaseEvaluationError, SourceIdentitiesBinding, StagedSubjectBinding,
};
