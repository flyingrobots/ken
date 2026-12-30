//! Pre-scan dispatch recheck boundary for admitted `data-query-ir/v2` joins
//! (`RFC-11` §J04, `V03`).
//!
//! Revalidates every identity bound inside a private [`CheckedJoinExecutionContext`]
//! (cancellation, query IR digest, relationship authorization, audience entitlement,
//! scope binding, disclosure policy, authorized relations, ordered subjects, cut
//! alignment, branch, catalog pair, local predicates, trust snapshot, admission policy,
//! and effective validity window) **before** invoking any downstream join execution closure.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::admit::{AccessDenialKind, AudienceGrant, CheckedAuthorization};
use crate::ir_v2::{JoinSide, QueryIrV2, query_ir_v2_digest_hex};
use crate::join_coverage::admit::CheckedJoinExecutionContext;
use crate::join_coverage::error::JoinDispatchError;
use crate::join_coverage::record::{JoinSubjectBinding, compute_local_predicates_digest};
use crate::join_typecheck::JoinAuthorizationPolicy;
use crate::trust::{PinnedCatalogPair, UtcTimestamp, WindowStatus};

/// Live contracts, ordered subjects, authorization policies, clock, and cancellation
/// token presented at join dispatch time and revalidated against
/// [`CheckedJoinExecutionContext`] before any execution occurs (`RFC-11` §J04).
#[derive(Debug, Clone, Copy)]
pub struct CheckedJoinDispatchContracts<'a> {
    /// Live ordered left subject binding at dispatch time.
    pub left_subject: &'a JoinSubjectBinding,
    /// Live ordered right subject binding at dispatch time.
    pub right_subject: &'a JoinSubjectBinding,
    /// Active pinned base + companion catalog pair.
    pub catalog_pair: &'a PinnedCatalogPair,
    /// Active deny-by-default relationship authorization policy.
    pub join_authorization: &'a JoinAuthorizationPolicy,
    /// Active audience grant, scope binding, and authorized relation allowlist.
    pub checked_authorization: &'a CheckedAuthorization,
    /// Active pinned `ken.trust-snapshot/v1` digest.
    pub trust_snapshot_digest: &'a str,
    /// Active admission policy digest.
    pub admission_policy_digest: &'a str,
    /// Explicit injected UTC timestamp at dispatch time (zero ambient clock reads).
    pub dispatch_time: UtcTimestamp,
    /// Cooperative cancellation flag checked before dispatch.
    pub cancelled: &'a AtomicBool,
}

/// Revalidates every bound identity on `checked` against `ir` and `contracts` prior to
/// join execution (`RFC-11` §J04).
///
/// # Errors
///
/// Returns [`JoinDispatchError`] if cancellation is set or any plan, policy, audience,
/// subject, cut, branch, predicate, catalog-pair, contract, or validity-window check fails.
pub fn revalidate_join_dispatch(
    checked: &CheckedJoinExecutionContext,
    ir: &QueryIrV2,
    contracts: &CheckedJoinDispatchContracts<'_>,
) -> Result<(), JoinDispatchError> {
    if contracts.cancelled.load(Ordering::SeqCst) {
        return Err(JoinDispatchError::Cancelled);
    }

    revalidate_authorization(checked, contracts)?;
    revalidate_validity_window(checked, contracts)?;
    revalidate_subjects_and_contracts(checked, contracts)?;
    revalidate_plan_and_predicates(checked, ir)?;

    if contracts.cancelled.load(Ordering::SeqCst) {
        return Err(JoinDispatchError::Cancelled);
    }
    Ok(())
}

/// Rechecks `checked` against `ir` and `contracts`, invoking `exec` **only** when every
/// bound join identity revalidates cleanly.
///
/// Refused or cancelled dispatches never invoke `exec`.
///
/// # Errors
///
/// Returns [`JoinDispatchError`] on any revalidation mismatch or cancellation.
pub fn dispatch_checked_join<T>(
    checked: &CheckedJoinExecutionContext,
    ir: &QueryIrV2,
    contracts: &CheckedJoinDispatchContracts<'_>,
    exec: impl FnOnce(&CheckedJoinExecutionContext) -> T,
) -> Result<T, JoinDispatchError> {
    revalidate_join_dispatch(checked, ir, contracts)?;
    Ok(exec(checked))
}

fn revalidate_authorization(
    checked: &CheckedJoinExecutionContext,
    contracts: &CheckedJoinDispatchContracts<'_>,
) -> Result<(), JoinDispatchError> {
    let plan = checked.typed_plan();
    if !contracts.join_authorization.is_authorized(
        plan.relationship(),
        plan.kind(),
        plan.direction(),
    ) {
        return Err(JoinDispatchError::UnauthorizedRelationship {
            relationship: plan.relationship().to_owned(),
            kind: plan.kind(),
            direction: plan.direction(),
        });
    }

    let auth = contracts.checked_authorization;
    if auth.grant != AudienceGrant::Entitled {
        return Err(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::AudienceNotEntitled,
            detail: format!("audience {:?} is not entitled at dispatch", auth.audience),
        });
    }
    if auth.audience != checked.audience() || auth.population_scope != checked.population_scope() {
        return Err(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: "dispatch audience or population scope disagreed with admitted context"
                .to_owned(),
        });
    }
    let scope_binding = auth
        .scope_binding()
        .map_err(|err| JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: err.to_string(),
        })?;
    if scope_binding.scope_digest() != checked.scope_digest() {
        return Err(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: "dispatch scopeDigest disagreed with admitted join context".to_owned(),
        });
    }
    if auth.disclosure_policy != checked.disclosure_policy() {
        return Err(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::ScopeBindingMismatch,
            detail: "dispatch disclosurePolicy disagreed with admitted join context".to_owned(),
        });
    }
    for obs in checked.required_observations() {
        if !auth.permitted_observations.contains(obs) {
            return Err(JoinDispatchError::AccessDenied {
                reason: AccessDenialKind::ObservationNotPermitted,
                detail: format!(
                    "required join observation {obs:?} is no longer permitted at dispatch"
                ),
            });
        }
    }
    if auth.authorized_relations != *checked.authorized_relations() {
        return Err(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: "authorized relation set changed after join admission".to_owned(),
        });
    }
    if !auth.authorized_relations.contains(plan.left_relation())
        || !auth.authorized_relations.contains(plan.right_relation())
    {
        return Err(JoinDispatchError::AccessDenied {
            reason: AccessDenialKind::RelationScopeDenied,
            detail: "dispatch authorization lacks one or both join relations".to_owned(),
        });
    }
    Ok(())
}

fn revalidate_validity_window(
    checked: &CheckedJoinExecutionContext,
    contracts: &CheckedJoinDispatchContracts<'_>,
) -> Result<(), JoinDispatchError> {
    let window = checked.validity_window();
    if window.status_at(contracts.dispatch_time) != WindowStatus::Active {
        return Err(JoinDispatchError::StaleAdmissionToken {
            dispatch_time: contracts.dispatch_time.to_canonical_string(),
            valid_from: window.valid_from().to_canonical_string(),
            valid_until: window.valid_until().to_canonical_string(),
        });
    }
    Ok(())
}

fn revalidate_subjects_and_contracts(
    checked: &CheckedJoinExecutionContext,
    contracts: &CheckedJoinDispatchContracts<'_>,
) -> Result<(), JoinDispatchError> {
    if contracts.left_subject.native_cut_digest != contracts.right_subject.native_cut_digest {
        return Err(JoinDispatchError::MisalignedCut {
            left_cut: contracts.left_subject.native_cut_digest.clone(),
            right_cut: contracts.right_subject.native_cut_digest.clone(),
            same_timestamp: contracts.left_subject.cut_timestamp
                == contracts.right_subject.cut_timestamp,
        });
    }
    check_dispatch_subject(
        JoinSide::Left,
        checked.left_subject(),
        contracts.left_subject,
    )?;
    check_dispatch_subject(
        JoinSide::Right,
        checked.right_subject(),
        contracts.right_subject,
    )?;

    check_contract(
        "baseCatalogDigest",
        checked.catalog_pair().base_catalog_digest(),
        contracts.catalog_pair.base_catalog_digest(),
    )?;
    check_contract(
        "evidenceCatalogDigest",
        checked.catalog_pair().evidence_catalog_digest(),
        contracts.catalog_pair.evidence_catalog_digest(),
    )?;
    check_contract(
        "trustSnapshotDigest",
        checked.trust_snapshot_digest(),
        contracts.trust_snapshot_digest,
    )?;
    check_contract(
        "admissionPolicyDigest",
        checked.admission_policy_digest(),
        contracts.admission_policy_digest,
    )?;
    Ok(())
}

fn check_dispatch_subject(
    side: JoinSide,
    expected: &JoinSubjectBinding,
    observed: &JoinSubjectBinding,
) -> Result<(), JoinDispatchError> {
    if expected.native_cut_digest != observed.native_cut_digest {
        return Err(JoinDispatchError::MisalignedCut {
            left_cut: expected.native_cut_digest.clone(),
            right_cut: observed.native_cut_digest.clone(),
            same_timestamp: expected.cut_timestamp == observed.cut_timestamp,
        });
    }
    check_subj(side, "relation", &expected.relation, &observed.relation)?;
    if expected.layer != observed.layer {
        return Err(JoinDispatchError::SubjectMismatch {
            side,
            field: "layer",
            expected: format!("{:?}", expected.layer),
            observed: format!("{:?}", observed.layer),
        });
    }
    check_subj(
        side,
        "providerKind",
        &expected.provider_kind,
        &observed.provider_kind,
    )?;
    check_subj(side, "namespace", &expected.namespace, &observed.namespace)?;
    check_subj(
        side,
        "cutTimestamp",
        &expected.cut_timestamp.to_canonical_string(),
        &observed.cut_timestamp.to_canonical_string(),
    )?;
    check_subj(
        side,
        "resolverVersion",
        &expected.resolver_version,
        &observed.resolver_version,
    )?;
    check_subj(side, "branchId", &expected.branch_id, &observed.branch_id)?;
    Ok(())
}

fn revalidate_plan_and_predicates(
    checked: &CheckedJoinExecutionContext,
    ir: &QueryIrV2,
) -> Result<(), JoinDispatchError> {
    let observed_digest = query_ir_v2_digest_hex(ir)?;
    if observed_digest != checked.query_ir_digest() {
        return Err(JoinDispatchError::PlanMismatch {
            expected: checked.query_ir_digest().to_owned(),
            observed: observed_digest,
        });
    }
    let join = ir.join_node();
    let left_pred = compute_local_predicates_digest(
        checked.typed_plan().left_relation(),
        &join.left.local_filters(),
        &ir.parameters,
    )
    .map_err(|_| JoinDispatchError::PredicateMismatch {
        side: JoinSide::Left,
        expected: checked.left_predicates_digest().to_owned(),
        observed: "<invalid>".to_owned(),
    })?;
    if left_pred != checked.left_predicates_digest() {
        return Err(JoinDispatchError::PredicateMismatch {
            side: JoinSide::Left,
            expected: checked.left_predicates_digest().to_owned(),
            observed: left_pred,
        });
    }
    let right_pred = compute_local_predicates_digest(
        checked.typed_plan().right_relation(),
        &join.right.local_filters(),
        &ir.parameters,
    )
    .map_err(|_| JoinDispatchError::PredicateMismatch {
        side: JoinSide::Right,
        expected: checked.right_predicates_digest().to_owned(),
        observed: "<invalid>".to_owned(),
    })?;
    if right_pred != checked.right_predicates_digest() {
        return Err(JoinDispatchError::PredicateMismatch {
            side: JoinSide::Right,
            expected: checked.right_predicates_digest().to_owned(),
            observed: right_pred,
        });
    }
    Ok(())
}

fn check_subj(
    side: JoinSide,
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), JoinDispatchError> {
    if expected != observed {
        return Err(JoinDispatchError::SubjectMismatch {
            side,
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}

fn check_contract(
    field: &'static str,
    expected: &str,
    observed: &str,
) -> Result<(), JoinDispatchError> {
    if expected != observed {
        return Err(JoinDispatchError::ContractMismatch {
            field,
            expected: expected.to_owned(),
            observed: observed.to_owned(),
        });
    }
    Ok(())
}
