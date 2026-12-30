//! Contract compatibility assessment and explicit cross-policy mapping validation
//! for offline two-investigation comparison (`Z02`, `RFC 04`, `RFC 13 §3 & §5`).

use ken_delta::CrossPolicyOptions;

use crate::compare::adapter::VerifiedSideState;
use crate::compare::{
    ComparisonRefusal, CompatibilityReport, ContractMismatch, PolicyComparisonMapping,
    SidePolicyIdentity,
};

/// Outcome of evaluating compatibility and optional policy mapping between two verified sides.
pub(crate) enum CompatibilityVerdict {
    /// Both sides satisfy strict same-policy compatibility (`mismatches.is_empty()`).
    SamePolicyCompatible { report: CompatibilityReport },
    /// Both sides differ on policy dimensions covered by an explicit approved mapping.
    CrossPolicyApproved {
        report: CompatibilityReport,
        options: CrossPolicyOptions,
    },
    /// Hard structural incompatibility that no policy mapping can reconcile.
    HardIncompatible {
        report: CompatibilityReport,
        refusals: Vec<ComparisonRefusal>,
    },
    /// Policy dimensions differ without an explicit, approved, matching policy mapping.
    PolicyMappingRequired {
        report: CompatibilityReport,
        refusals: Vec<ComparisonRefusal>,
    },
}

/// Checks full contract & policy compatibility between `left` and `right`, requiring
/// an explicit, approved, matching [`PolicyComparisonMapping`] for any policy change.
#[allow(clippy::too_many_lines)]
pub(crate) fn assess_compatibility(
    left_artifact_digest: Option<&str>,
    right_artifact_digest: Option<&str>,
    left: &VerifiedSideState,
    right: &VerifiedSideState,
    mapping: Option<&PolicyComparisonMapping>,
) -> CompatibilityVerdict {
    let lp = &left.policy_identity;
    let rp = &right.policy_identity;

    let same_artifact = left_artifact_digest
        .zip(right_artifact_digest)
        .is_some_and(|(l, r)| l == r);
    let same_cut = left.inputs.cut_id == right.inputs.cut_id
        && left.is_counterfactual == right.is_counterfactual
        && left.scenario_digest == right.scenario_digest;

    let mut mismatches = Vec::new();
    let mut hard_refusals = Vec::new();
    let mut policy_refusals = Vec::new();

    // Hard structural dimensions that cannot be reconciled across investigations.
    check_hard_dim(
        "providerKind",
        "INCOMPATIBLE_PROVIDER",
        &lp.provider_kind,
        &rp.provider_kind,
        &mut mismatches,
        &mut hard_refusals,
    );
    check_hard_dim(
        "namespace",
        "INCOMPATIBLE_NAMESPACE",
        &lp.namespace,
        &rp.namespace,
        &mut mismatches,
        &mut hard_refusals,
    );
    check_hard_dim(
        "relation",
        "INCOMPATIBLE_RELATION",
        &lp.relation,
        &rp.relation,
        &mut mismatches,
        &mut hard_refusals,
    );
    check_hard_dim(
        "resolutionProfileDigest",
        "INCOMPATIBLE_RESOLUTION_PROFILE",
        &lp.resolution_profile_digest,
        &rp.resolution_profile_digest,
        &mut mismatches,
        &mut hard_refusals,
    );

    // Policy dimensions (fail closed under same-policy; require explicit approved mapping).
    let query_diff = check_policy_dim(
        "queryIrDigest",
        "INCOMPATIBLE_QUERY_IR",
        &lp.query_ir_digest,
        &rp.query_ir_digest,
        &mut mismatches,
        &mut policy_refusals,
    );
    let catalog_diff = check_policy_dim(
        "catalogDigest",
        "INCOMPATIBLE_CATALOG",
        &lp.catalog_digest,
        &rp.catalog_digest,
        &mut mismatches,
        &mut policy_refusals,
    );
    // Evidence catalog digest tracks the companion of the base catalog; if base catalog
    // matches but evidence catalog differs, treat it as a catalog policy change.
    let ev_catalog_diff = check_policy_dim(
        "evidenceCatalogDigest",
        "INCOMPATIBLE_EVIDENCE_CATALOG",
        &lp.evidence_catalog_digest,
        &rp.evidence_catalog_digest,
        &mut mismatches,
        &mut policy_refusals,
    );
    let num_id_diff = check_policy_dim(
        "numericProfileId",
        "UNMATCHED_NUMERIC_PROFILE",
        &lp.numeric_profile_id,
        &rp.numeric_profile_id,
        &mut mismatches,
        &mut policy_refusals,
    );
    let num_digest_diff = check_policy_dim(
        "numericProfileDigest",
        "UNMATCHED_NUMERIC_PROFILE",
        &lp.numeric_profile_digest,
        &rp.numeric_profile_digest,
        &mut mismatches,
        &mut policy_refusals,
    );
    let exec_diff = check_policy_dim(
        "executionProfile",
        "UNMATCHED_EXECUTION_PROFILE",
        &lp.execution_profile,
        &rp.execution_profile,
        &mut mismatches,
        &mut policy_refusals,
    );
    let scope_diff = check_policy_dim(
        "scopeDigest",
        "INCOMPATIBLE_SCOPE",
        &lp.scope_digest,
        &rp.scope_digest,
        &mut mismatches,
        &mut policy_refusals,
    );

    let report = CompatibilityReport {
        compatible: mismatches.is_empty(),
        same_artifact,
        same_cut,
        mismatches,
    };

    if report.compatible {
        return CompatibilityVerdict::SamePolicyCompatible { report };
    }

    if !hard_refusals.is_empty() {
        hard_refusals.extend(policy_refusals);
        return CompatibilityVerdict::HardIncompatible {
            report,
            refusals: hard_refusals,
        };
    }

    let Some(map) = mapping else {
        policy_refusals.push(ComparisonRefusal {
            code: "UNAPPROVED_POLICY_COMPARISON".to_owned(),
            side: None,
            dimension: None,
            detail: "policy dimensions differ between investigations; an explicit approved policy comparison mapping is required".to_owned(),
        });
        return CompatibilityVerdict::PolicyMappingRequired {
            report,
            refusals: policy_refusals,
        };
    };

    validate_explicit_mapping(
        map,
        lp,
        rp,
        PolicyDiffFlags {
            query_diff,
            catalog_diff: catalog_diff || ev_catalog_diff,
            numeric_diff: num_id_diff || num_digest_diff,
            exec_diff,
            scope_diff,
        },
        report,
        policy_refusals,
    )
}

#[derive(Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "internal dimension-diff bitset mirroring CrossPolicyOptions"
)]
struct PolicyDiffFlags {
    query_diff: bool,
    catalog_diff: bool,
    numeric_diff: bool,
    exec_diff: bool,
    scope_diff: bool,
}

fn validate_explicit_mapping(
    map: &PolicyComparisonMapping,
    lp: &SidePolicyIdentity,
    rp: &SidePolicyIdentity,
    diffs: PolicyDiffFlags,
    report: CompatibilityReport,
    mut base_refusals: Vec<ComparisonRefusal>,
) -> CompatibilityVerdict {
    if !map.approved {
        base_refusals.push(ComparisonRefusal {
            code: "UNAPPROVED_POLICY_COMPARISON".to_owned(),
            side: None,
            dimension: None,
            detail: format!(
                "policy mapping {:?} has approved=false; unapproved policy comparisons are refused",
                map.mapping_id
            ),
        });
        return CompatibilityVerdict::PolicyMappingRequired {
            report,
            refusals: base_refusals,
        };
    }

    let mut binding_mismatch = false;
    if let Some(exp_left) = map.expected_left_numeric_profile_id.as_deref()
        && exp_left != lp.numeric_profile_id
    {
        binding_mismatch = true;
        base_refusals.push(ComparisonRefusal {
            code: "POLICY_MAPPING_MISMATCH".to_owned(),
            side: Some(crate::compare::ComparisonSide::Left),
            dimension: Some("numericProfileId".to_owned()),
            detail: format!(
                "mapping {:?} expected left numericProfileId {exp_left:?}, observed {:?}",
                map.mapping_id, lp.numeric_profile_id
            ),
        });
    }
    if let Some(exp_right) = map.expected_right_numeric_profile_id.as_deref()
        && exp_right != rp.numeric_profile_id
    {
        binding_mismatch = true;
        base_refusals.push(ComparisonRefusal {
            code: "POLICY_MAPPING_MISMATCH".to_owned(),
            side: Some(crate::compare::ComparisonSide::Right),
            dimension: Some("numericProfileId".to_owned()),
            detail: format!(
                "mapping {:?} expected right numericProfileId {exp_right:?}, observed {:?}",
                map.mapping_id, rp.numeric_profile_id
            ),
        });
    }
    if binding_mismatch {
        return CompatibilityVerdict::PolicyMappingRequired {
            report,
            refusals: base_refusals,
        };
    }

    let mut uncovered = Vec::new();
    if diffs.query_diff && !map.allow_query_ir_change {
        uncovered.push("queryIrDigest");
    }
    if diffs.catalog_diff && !map.allow_catalog_change {
        uncovered.push("catalogDigest");
    }
    if diffs.numeric_diff && !map.allow_numeric_profile_change {
        uncovered.push("numericProfile");
    }
    if diffs.exec_diff && !map.allow_execution_profile_change {
        uncovered.push("executionProfile");
    }
    if diffs.scope_diff && !map.allow_scope_change {
        uncovered.push("scopeDigest");
    }

    if !uncovered.is_empty() {
        base_refusals.push(ComparisonRefusal {
            code: "UNAPPROVED_POLICY_COMPARISON".to_owned(),
            side: None,
            dimension: Some(uncovered.join(",")),
            detail: format!(
                "policy mapping {:?} does not authorize observed policy difference(s): {}",
                map.mapping_id,
                uncovered.join(", ")
            ),
        });
        return CompatibilityVerdict::PolicyMappingRequired {
            report,
            refusals: base_refusals,
        };
    }

    CompatibilityVerdict::CrossPolicyApproved {
        report,
        options: CrossPolicyOptions {
            allow_query_ir_change: map.allow_query_ir_change,
            allow_catalog_change: map.allow_catalog_change,
            allow_numeric_profile_change: map.allow_numeric_profile_change,
            allow_execution_profile_change: map.allow_execution_profile_change,
            allow_scope_change: map.allow_scope_change,
        },
    }
}

fn check_hard_dim(
    dimension: &str,
    code: &str,
    left: &str,
    right: &str,
    mismatches: &mut Vec<ContractMismatch>,
    refusals: &mut Vec<ComparisonRefusal>,
) {
    if left != right {
        mismatches.push(ContractMismatch {
            dimension: dimension.to_owned(),
            left: left.to_owned(),
            right: right.to_owned(),
        });
        refusals.push(ComparisonRefusal {
            code: code.to_owned(),
            side: None,
            dimension: Some(dimension.to_owned()),
            detail: format!("incompatible {dimension}: left={left:?}, right={right:?}"),
        });
    }
}

fn check_policy_dim(
    dimension: &str,
    code: &str,
    left: &str,
    right: &str,
    mismatches: &mut Vec<ContractMismatch>,
    refusals: &mut Vec<ComparisonRefusal>,
) -> bool {
    if left == right {
        false
    } else {
        mismatches.push(ContractMismatch {
            dimension: dimension.to_owned(),
            left: left.to_owned(),
            right: right.to_owned(),
        });
        if !refusals
            .iter()
            .any(|r| r.code == code && r.dimension.as_deref() == Some(dimension))
        {
            refusals.push(ComparisonRefusal {
                code: code.to_owned(),
                side: None,
                dimension: Some(dimension.to_owned()),
                detail: format!("unmatched {dimension}: left={left:?}, right={right:?}"),
            });
        }
        true
    }
}
