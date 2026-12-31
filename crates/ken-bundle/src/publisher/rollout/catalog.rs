//! Canonical capability profiles, evidence probe taxonomy, version pins, and
//! independent negative-control proof records for release rollout verification
//! (`RFC 12` §5–§6, `DC06`, `DC08`, `EF10`, `Z03`).

use std::collections::{BTreeMap, BTreeSet};

use ken_catalog::{CATALOG_V2_FORMAT, EVIDENCE_CATALOG_V1_FORMAT};
use ken_compiler::evidence::{DEFAULT_COVERAGE_CHECK_VERSION, DEFAULT_EVIDENCE_RULESET_VERSION};
use ken_compiler::{DATA_QUERY_IR_V2_VERSION, DATA_QUERY_IR_VERSION};
use ken_delta::BRANCH_RECEIPT_VERSION;
use ken_exec::{
    CHECKED_EXECUTION_RECEIPT_VERSION, DERIVATION_RECEIPT_VERSION, JOIN_RECEIPT_VERSION,
};
use ken_history::ASSERTION_OVERLAY_VERSION;
use serde::{Deserialize, Serialize};

use crate::bundle::BUNDLE_FORMAT_VERSION;
use crate::html::{HTML_CARRIER_PROFILE_V1, HTML_OFFLINE_READER_SHELL_VERSION};
use crate::publisher::{
    CHILD_CARRIER_INVENTORY_VERSION, DISCLOSURE_INVENTORY_VERSION, DISCLOSURE_RULE_VERSION,
    JOIN_DISCLOSURE_INVENTORY_VERSION, MANAGED_GATE_AUDIT_VERSION, PROJECTED_CLAIM_VERSION,
    PUBLISHER_STORE_FORMAT_VERSION, RELEASE_DECISION_VERSION, RELEASE_POLICY_VERSION,
    STAGED_BYTE_INVENTORY_VERSION,
};
use crate::v2::BUNDLE_V2_FORMAT_VERSION;

/// Wire schema version for tamper-evident release checklists (`Z03`).
pub const RELEASE_CHECKLIST_VERSION: &str = "ken.release-checklist/v1";

/// Canonical G0 digest domain for [`super::checklist::ReleaseChecklist`] indices.
pub const RELEASE_CHECKLIST_DOMAIN: &str = "ken.release-checklist/v1";

/// Wire schema version for operational rollout rehearsal reports (`Z03`).
pub const ROLLOUT_REHEARSAL_REPORT_VERSION: &str = "ken.rollout-rehearsal-report/v1";

/// Canonical G0 digest domain for operational rollout rehearsal reports.
pub const ROLLOUT_REHEARSAL_REPORT_DOMAIN: &str = "ken.rollout-rehearsal-report/v1";

/// Wire schema version for the canonical version-support matrix (`Z03`).
pub const VERSION_SUPPORT_MATRIX_VERSION: &str = "ken.version-support-matrix/v1";

/// Pinned `ken-fuzz` join conformance exam ledger wire version (`V09`).
pub const PINNED_JOIN_EXAM_LEDGER_VERSION: &str = "ken.join-conformance-exam/v1";

/// Pinned `ken-wasm-core` replay parity report wire version (`T12`).
pub const PINNED_REPLAY_PARITY_REPORT_VERSION: &str = "ken.replay-parity-report/v1";

/// Pinned `ken-cli` managed publication config wire version (`U13`).
pub const PINNED_MANAGED_PUBLISH_CONFIG_VERSION: &str = "ken.managed-publish-config/v1";

/// Pinned `ken-cli` local Parley-vous provider config wire version (`T13`).
pub const PINNED_LOCAL_PROVIDER_CONFIG_VERSION: &str = "ken.local-provider-config/v1";

/// Ratified architectural decisions gating proposed capability profiles (`docs/adr/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RatifiedAdrId {
    /// `ADR 0000`: Ecosystem G0 audit and canonical framing decisions.
    Adr0000,
    /// `ADR 0001`: Operation-specific evidence footprints and coverage verification.
    Adr0001,
    /// `ADR 0002`: Bound evidence-catalog v1 companion and opt-in bounded joins.
    Adr0002,
    /// `ADR 0003`: Whole-carrier publisher responsibility and composition disclosure.
    Adr0003,
    /// `ADR 0004`: Distinct branch receipts for hypothetical source retractions and carriers.
    Adr0004,
}

impl RatifiedAdrId {
    /// Complete ordered list of all five ratified architectural decision records.
    pub const ALL: [Self; 5] = [
        Self::Adr0000,
        Self::Adr0001,
        Self::Adr0002,
        Self::Adr0003,
        Self::Adr0004,
    ];

    /// Stable canonical string identifier for this ADR.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adr0000 => "ADR-0000",
            Self::Adr0001 => "ADR-0001",
            Self::Adr0002 => "ADR-0002",
            Self::Adr0003 => "ADR-0003",
            Self::Adr0004 => "ADR-0004",
        }
    }
}

/// Top-level evidence exam families defined in `docs/topics/verification/evidence-exam.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceFamily {
    /// Query coverage and evidence footprint probes (`EF01`–`EF10`).
    QueryCoverage,
    /// Structural catalog contracts and bounded joins (`J01`–`J08`).
    ContractsAndJoins,
    /// Managed publisher disclosure and release composition (`DC01`–`DC08`).
    PublisherDisclosure,
    /// Hypothetical source retractions and portable replay (`PR01`–`PR08`).
    PortableReplay,
}

impl EvidenceFamily {
    /// Complete ordered list of all four evidence exam families.
    pub const ALL: [Self; 4] = [
        Self::QueryCoverage,
        Self::ContractsAndJoins,
        Self::PublisherDisclosure,
        Self::PortableReplay,
    ];

    /// Stable lowercase identifier for this evidence family.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueryCoverage => "query_coverage",
            Self::ContractsAndJoins => "contracts_and_joins",
            Self::PublisherDisclosure => "publisher_disclosure",
            Self::PortableReplay => "portable_replay",
        }
    }
}

/// Every required acceptance probe across RFC 10–13 (`EF01`–`EF10`, `J01`–`J08`, `DC01`–`DC08`, `PR01`–`PR08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EvidenceProbeId {
    /// `EF01`: Operator static footprints and request identity bindings.
    Ef01,
    /// `EF02`: Population coverage completeness and wider-population refusal.
    Ef02,
    /// `EF03`: Calendar partition closure, deduplication, and hole/conflict refusal.
    Ef03,
    /// `EF04`: Witness binding mutation matrix and authoritative reconstruction.
    Ef04,
    /// `EF05`: Exact sufficient-statistics rewrites rejecting mean-of-means.
    Ef05,
    /// `EF06`: Hidden runner-up promotion and preview/tie refusal.
    Ef06,
    /// `EF07`: Operation-specific coverage separating totals from explanations/branches.
    Ef07,
    /// `EF08`: Checked dispatch binding, zero-scan static refusal, and cancellation.
    Ef08,
    /// `EF09`: Independent small-world footprint conformance oracle.
    Ef09,
    /// `EF10`: Audience-grant enforcement and zero-byte refusal on unentitled targets.
    Ef10,
    /// `J01`: Bound `ken.evidence-catalog/v1` companion digest stability and stale-pair refusal.
    J01,
    /// `J02`: Pinned Wesley structural transport parity against manual companion normalization.
    J02,
    /// `J03`: V1 join refusal and v2 static relationship typecheck before scanning.
    J03,
    /// `J04`: Aligned right match coverage over demanded left keys.
    J04,
    /// `J05`: Bounded forward `Inner`/`Left` join execution and versioned receipts.
    J05,
    /// `J06`: Forward/reverse `Anti` join absence semantics and negative evidence.
    J06,
    /// `J07`: Joined counterfactual branch restoration and unprojected relationship disclosure.
    J07,
    /// `J08`: Independent nested-loop oracle, 36 permutations, cancellation, budget, and fuzzing.
    J08,
    /// `DC01`: Independent release policy validation, missing-grant `Deny`, unknown-class `Review`.
    Dc01,
    /// `DC02`: Deterministic projected claims, staged byte inventory, and marker scanning.
    Dc02,
    /// `DC03`: Cross-release linkage and implicit association authorization.
    Dc03,
    /// `DC04`: Protected unit resolution and strict interior residual class checks.
    Dc04,
    /// `DC05`: Whole-candidate composition across all A/B/C orderings and payroll subtraction.
    Dc05,
    /// `DC06`: Serializable multi-domain commit, concurrent race control, and history loss refusal.
    Dc06,
    /// `DC07`: Commit-before-delivery crash recovery and changed-byte retry refusal.
    Dc07,
    /// `DC08`: Uniform `RELEASE_BLOCKED` refusal across adapters, logs, and disabled rollouts.
    Dc08,
    /// `PR01`: Row filtering vs source assertion withdrawal distinction and keyboard UX.
    Pr01,
    /// `PR02`: Hypothetical scenario resolution and predecessor restoration under tombstones.
    Pr02,
    /// `PR03`: Ranked branch recomputation and E19 evidence-only zero-delta attribution.
    Pr03,
    /// `PR04`: Relocated `.ken`/`.html` v2 carriers, v1 compatibility, and child assembly.
    Pr04,
    /// `PR05`: Independent native carrier verification with withheld expected outputs.
    Pr05,
    /// `PR06`: Native-to-offline-browser-to-native differential replay parity and numeric corpus.
    Pr06,
    /// `PR07`: Managed child publication gate and aggregate-only fresh-cut rebuild.
    Pr07,
    /// `PR08`: Local zero-network offline reading and opt-in connected reader boundary.
    Pr08,
}

impl EvidenceProbeId {
    /// Complete ordered list of all 34 acceptance probes across all 4 evidence families.
    pub const ALL: [Self; 34] = [
        Self::Ef01,
        Self::Ef02,
        Self::Ef03,
        Self::Ef04,
        Self::Ef05,
        Self::Ef06,
        Self::Ef07,
        Self::Ef08,
        Self::Ef09,
        Self::Ef10,
        Self::J01,
        Self::J02,
        Self::J03,
        Self::J04,
        Self::J05,
        Self::J06,
        Self::J07,
        Self::J08,
        Self::Dc01,
        Self::Dc02,
        Self::Dc03,
        Self::Dc04,
        Self::Dc05,
        Self::Dc06,
        Self::Dc07,
        Self::Dc08,
        Self::Pr01,
        Self::Pr02,
        Self::Pr03,
        Self::Pr04,
        Self::Pr05,
        Self::Pr06,
        Self::Pr07,
        Self::Pr08,
    ];

    /// Stable canonical string identifier for this probe (e.g. `"EF10"`, `"DC06"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ef01 => "EF01",
            Self::Ef02 => "EF02",
            Self::Ef03 => "EF03",
            Self::Ef04 => "EF04",
            Self::Ef05 => "EF05",
            Self::Ef06 => "EF06",
            Self::Ef07 => "EF07",
            Self::Ef08 => "EF08",
            Self::Ef09 => "EF09",
            Self::Ef10 => "EF10",
            Self::J01 => "J01",
            Self::J02 => "J02",
            Self::J03 => "J03",
            Self::J04 => "J04",
            Self::J05 => "J05",
            Self::J06 => "J06",
            Self::J07 => "J07",
            Self::J08 => "J08",
            Self::Dc01 => "DC01",
            Self::Dc02 => "DC02",
            Self::Dc03 => "DC03",
            Self::Dc04 => "DC04",
            Self::Dc05 => "DC05",
            Self::Dc06 => "DC06",
            Self::Dc07 => "DC07",
            Self::Dc08 => "DC08",
            Self::Pr01 => "PR01",
            Self::Pr02 => "PR02",
            Self::Pr03 => "PR03",
            Self::Pr04 => "PR04",
            Self::Pr05 => "PR05",
            Self::Pr06 => "PR06",
            Self::Pr07 => "PR07",
            Self::Pr08 => "PR08",
        }
    }

    /// Parses a canonical probe string (e.g. `"EF10"`, `"J07"`, `"DC06"`, `"PR08"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|probe| probe.as_str() == raw)
    }

    /// Returns the owning [`EvidenceFamily`] for this probe.
    #[must_use]
    pub const fn family(self) -> EvidenceFamily {
        match self {
            Self::Ef01
            | Self::Ef02
            | Self::Ef03
            | Self::Ef04
            | Self::Ef05
            | Self::Ef06
            | Self::Ef07
            | Self::Ef08
            | Self::Ef09
            | Self::Ef10 => EvidenceFamily::QueryCoverage,
            Self::J01
            | Self::J02
            | Self::J03
            | Self::J04
            | Self::J05
            | Self::J06
            | Self::J07
            | Self::J08 => EvidenceFamily::ContractsAndJoins,
            Self::Dc01
            | Self::Dc02
            | Self::Dc03
            | Self::Dc04
            | Self::Dc05
            | Self::Dc06
            | Self::Dc07
            | Self::Dc08 => EvidenceFamily::PublisherDisclosure,
            Self::Pr01
            | Self::Pr02
            | Self::Pr03
            | Self::Pr04
            | Self::Pr05
            | Self::Pr06
            | Self::Pr07
            | Self::Pr08 => EvidenceFamily::PortableReplay,
        }
    }

    /// Canonical version-pin component keys that this probe run must declare.
    #[must_use]
    pub const fn required_version_pin_keys(self) -> &'static [&'static str] {
        match self {
            Self::Ef01 => &["evidence_rules", "query_ir.v1"],
            Self::Ef02 | Self::Ef03 | Self::Ef04 => &["coverage_check"],
            Self::Ef05 => &["derivation_receipt"],
            Self::Ef06 | Self::Ef07 | Self::Ef09 => &["evidence_rules"],
            Self::Ef08 => &["checked_execution_receipt"],
            Self::Ef10 => &["checked_execution_receipt", "release_checklist"],
            Self::J01 | Self::J02 => &["catalog.base", "catalog.companion"],
            Self::J03 => &["query_ir.v1", "query_ir.v2"],
            Self::J04 => &["coverage_check", "query_ir.v2"],
            Self::J05 | Self::J06 => &["join_receipt", "query_ir.v2"],
            Self::J07 => &["join_disclosure_inventory", "join_receipt"],
            Self::J08 => &["join_exam_ledger"],
            Self::Dc01 => &["release_policy"],
            Self::Dc02 => &["projected_claim", "staged_byte_inventory"],
            Self::Dc03 => &["disclosure_inventory", "release_policy"],
            Self::Dc04 => &["disclosure_rules"],
            Self::Dc05 => &["disclosure_rules", "release_decision"],
            Self::Dc06 => &["publisher_store", "release_decision"],
            Self::Dc07 => &["publisher_store"],
            Self::Dc08 => &[
                "managed_publish_config",
                "managed_release_audit",
                "release_checklist",
            ],
            Self::Pr01 => &["assertion_overlay", "offline_reader_shell"],
            Self::Pr02 => &["assertion_overlay"],
            Self::Pr03 => &["branch_receipt"],
            Self::Pr04 => &["bundle.v1", "bundle.v2", "html_carrier"],
            Self::Pr05 => &["bundle.v2", "html_carrier"],
            Self::Pr06 => &["offline_reader_shell", "replay_parity_report"],
            Self::Pr07 => &["child_carrier_inventory", "release_decision"],
            Self::Pr08 => &["local_provider_config"],
        }
    }
}

/// Seven independently gated capability profiles from `docs/topics/verification/evidence-exam.md` §3.
///
/// Every capability profile defaults to **disabled** (`enabled = false`); legacy v1 (`G6`)
/// remains preserved at its original scope and is never gated as a new profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityProfile {
    /// Operation-specific evidence footprints and verified coverage (`ADR-0001`, `ADR-0002`).
    EvidenceBackedExecution,
    /// Pinned Wesley structural metadata transport (`J02`).
    StructuralInterchange,
    /// Private offline source-retraction replay across `.ken` and `.html` carriers (`ADR-0004`).
    PrivateOfflineSourceReplay,
    /// Managed publication gate, composition ledger, and child handoff (`ADR-0003`).
    ManagedDelivery,
    /// Opt-in `data-query-ir/v2` bounded single-equijoin execution (`J01`–`J06`, `J08`).
    JoinedExecution,
    /// Opt-in joined counterfactual scenarios and managed joined disclosure (`J07` + full gates).
    JoinedScenarioAndExport,
    /// Opt-in local Parley-vous connected reader preserving offline isolation (`PR08`).
    ConnectedReader,
}

impl CapabilityProfile {
    /// Complete ordered list of all seven gated capability profiles.
    pub const ALL: [Self; 7] = [
        Self::EvidenceBackedExecution,
        Self::StructuralInterchange,
        Self::PrivateOfflineSourceReplay,
        Self::ManagedDelivery,
        Self::JoinedExecution,
        Self::JoinedScenarioAndExport,
        Self::ConnectedReader,
    ];

    /// Stable lowercase identifier for this capability profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EvidenceBackedExecution => "evidence_backed_execution",
            Self::StructuralInterchange => "structural_interchange",
            Self::PrivateOfflineSourceReplay => "private_offline_source_replay",
            Self::ManagedDelivery => "managed_delivery",
            Self::JoinedExecution => "joined_execution",
            Self::JoinedScenarioAndExport => "joined_scenario_and_export",
            Self::ConnectedReader => "connected_reader",
        }
    }

    /// Always returns `false`: no new capability profile ships enabled by default.
    #[must_use]
    pub const fn default_enabled(self) -> bool {
        let _ = self;
        false
    }

    /// Direct prerequisite capability profiles that must also satisfy their gates.
    #[must_use]
    pub const fn prerequisite_profiles(self) -> &'static [Self] {
        match self {
            Self::EvidenceBackedExecution
            | Self::StructuralInterchange
            | Self::PrivateOfflineSourceReplay
            | Self::ConnectedReader => &[],
            Self::ManagedDelivery | Self::JoinedExecution => &[Self::EvidenceBackedExecution],
            Self::JoinedScenarioAndExport => &[
                Self::JoinedExecution,
                Self::PrivateOfflineSourceReplay,
                Self::ManagedDelivery,
            ],
        }
    }

    /// Ratified ADRs required before enabling this capability profile.
    #[must_use]
    pub const fn required_adrs(self) -> &'static [RatifiedAdrId] {
        match self {
            Self::EvidenceBackedExecution => &[
                RatifiedAdrId::Adr0000,
                RatifiedAdrId::Adr0001,
                RatifiedAdrId::Adr0002,
            ],
            Self::StructuralInterchange | Self::JoinedExecution => {
                &[RatifiedAdrId::Adr0000, RatifiedAdrId::Adr0002]
            }
            Self::PrivateOfflineSourceReplay | Self::ConnectedReader => {
                &[RatifiedAdrId::Adr0000, RatifiedAdrId::Adr0004]
            }
            Self::ManagedDelivery => &[RatifiedAdrId::Adr0000, RatifiedAdrId::Adr0003],
            Self::JoinedScenarioAndExport => &[
                RatifiedAdrId::Adr0000,
                RatifiedAdrId::Adr0001,
                RatifiedAdrId::Adr0002,
                RatifiedAdrId::Adr0003,
                RatifiedAdrId::Adr0004,
            ],
        }
    }

    /// Directly required evidence probes for this capability profile (`evidence-exam.md` §3).
    #[must_use]
    pub const fn direct_required_probes(self) -> &'static [EvidenceProbeId] {
        match self {
            Self::EvidenceBackedExecution => &[
                EvidenceProbeId::Ef01,
                EvidenceProbeId::Ef02,
                EvidenceProbeId::Ef03,
                EvidenceProbeId::Ef04,
                EvidenceProbeId::Ef05,
                EvidenceProbeId::Ef06,
                EvidenceProbeId::Ef07,
                EvidenceProbeId::Ef08,
                EvidenceProbeId::Ef09,
                EvidenceProbeId::J01,
            ],
            Self::StructuralInterchange => &[EvidenceProbeId::J02],
            Self::PrivateOfflineSourceReplay => &[
                EvidenceProbeId::Pr01,
                EvidenceProbeId::Pr02,
                EvidenceProbeId::Pr03,
                EvidenceProbeId::Pr04,
                EvidenceProbeId::Pr05,
                EvidenceProbeId::Pr06,
            ],
            Self::ManagedDelivery => &[
                EvidenceProbeId::Ef10,
                EvidenceProbeId::Dc01,
                EvidenceProbeId::Dc02,
                EvidenceProbeId::Dc03,
                EvidenceProbeId::Dc04,
                EvidenceProbeId::Dc05,
                EvidenceProbeId::Dc06,
                EvidenceProbeId::Dc07,
                EvidenceProbeId::Dc08,
                EvidenceProbeId::Pr07,
            ],
            Self::JoinedExecution => &[
                EvidenceProbeId::J01,
                EvidenceProbeId::J02,
                EvidenceProbeId::J03,
                EvidenceProbeId::J04,
                EvidenceProbeId::J05,
                EvidenceProbeId::J06,
                EvidenceProbeId::J08,
            ],
            Self::JoinedScenarioAndExport => &[EvidenceProbeId::J07, EvidenceProbeId::J08],
            Self::ConnectedReader => &[EvidenceProbeId::Pr08],
        }
    }

    /// Effective transitive set of required probes including all prerequisite profiles.
    #[must_use]
    pub fn effective_required_probes(self) -> BTreeSet<EvidenceProbeId> {
        let mut out: BTreeSet<EvidenceProbeId> =
            self.direct_required_probes().iter().copied().collect();
        for prereq in self.prerequisite_profiles() {
            out.extend(prereq.effective_required_probes());
        }
        out
    }

    /// Canonical version-pin component keys required before enabling this profile.
    #[must_use]
    pub const fn required_version_pin_keys(self) -> &'static [&'static str] {
        match self {
            Self::EvidenceBackedExecution => &[
                "bundle.v1",
                "catalog.base",
                "catalog.companion",
                "query_ir.v1",
                "evidence_rules",
                "coverage_check",
                "derivation_receipt",
                "checked_execution_receipt",
            ],
            Self::StructuralInterchange => &["catalog.base", "catalog.companion"],
            Self::PrivateOfflineSourceReplay => &[
                "bundle.v1",
                "bundle.v2",
                "html_carrier",
                "offline_reader_shell",
                "assertion_overlay",
                "branch_receipt",
                "replay_parity_report",
            ],
            Self::ManagedDelivery => &[
                "bundle.v1",
                "bundle.v2",
                "release_policy",
                "release_decision",
                "disclosure_rules",
                "disclosure_inventory",
                "projected_claim",
                "staged_byte_inventory",
                "child_carrier_inventory",
                "publisher_store",
                "managed_publish_config",
                "managed_release_audit",
                "release_checklist",
            ],
            Self::JoinedExecution => &[
                "catalog.base",
                "catalog.companion",
                "query_ir.v1",
                "query_ir.v2",
                "join_receipt",
                "join_exam_ledger",
            ],
            Self::JoinedScenarioAndExport => &[
                "query_ir.v2",
                "join_receipt",
                "join_disclosure_inventory",
                "join_exam_ledger",
                "release_policy",
                "release_decision",
                "publisher_store",
                "branch_receipt",
            ],
            Self::ConnectedReader => &["bundle.v1", "bundle.v2", "local_provider_config"],
        }
    }
}

/// Pinned component schema version and digest/producer tag required by the release checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VersionPin {
    /// Logical component key (e.g. `"release_policy"`, `"bundle.v2"`).
    pub component: String,
    /// Exact pinned wire schema version string (e.g. `"ken.release-policy/v1"`).
    pub schema_version: String,
    /// Pinned producer, profile, or contract tag.
    pub expected_digest_or_tag: String,
}

/// Preserved historical v1 (`G6`) receipt anchor verified alongside every rollout checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyV1ReceiptAnchor {
    /// Repository documentation path recording the historical G6 exam receipt.
    pub receipt_doc_path: String,
    /// Must stay pinned to `ken.investigation-bundle/v1`.
    pub bundle_format_version: String,
    /// Lowercase 64-hex SHA-256 manifest digest of the verified v1 regression bundle.
    pub manifest_digest: String,
}

/// Verdict recorded for one required probe run (`evidence-exam.md` §1 step 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVerdict {
    /// Probe passed with matching candidate identity and zero failures or skips.
    Pass,
    /// Probe failed.
    Fail,
    /// Probe was blocked by a missing prerequisite.
    Blocked,
    /// Probe was not executed.
    Unrun,
    /// Probe was skipped (skips never inherit earlier results).
    Skipped,
}

/// Independent verdict for a denial / negative-control check inside a probe run.
///
/// Guards against the known failure mode where an aggregate green CI summary hides a
/// skipped, ignored, missing, or leaking denial test (`Z03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegativeControlVerdict {
    /// Negative control executed and verified denial with zero unexpected allows and zero bytes.
    VerifiedDenial,
    /// Expected negative control was missing from the run.
    Missing,
    /// Negative control was skipped.
    Skipped,
    /// Negative control was marked ignored.
    Ignored,
    /// Negative control failed to deny an unauthorized or invalid input.
    FailedToDeny,
}

/// Auditable proof record for a single independently verified negative control (`Z03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NegativeControlProof {
    /// Stable negative-control identifier.
    pub control_id: String,
    /// Named test suite path executing this negative control.
    pub suite_name: String,
    /// Exact test target or boundary module verifying the denial.
    pub test_name: String,
    /// Observed negative-control verdict (`VerifiedDenial` required).
    pub verdict: NegativeControlVerdict,
    /// Number of refusal cases actually executed (must be `>= 1`).
    pub refusal_cases_executed: usize,
    /// Number of unexpected allows observed (must be `0`).
    pub unexpected_allows: usize,
    /// Recipient-visible bytes delivered during refusal checks (must be `0`).
    pub delivered_bytes_on_refusal: u64,
    /// Lowercase 64-hex SHA-256 digest of the negative-control evidence record.
    pub proof_digest: String,
}

/// Retained proof run for one required evidence probe in [`super::checklist::ReleaseChecklist`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetainedProbeRun {
    /// Required probe identifier.
    pub probe: EvidenceProbeId,
    /// Probe verdict (`Pass` required).
    pub verdict: ProbeVerdict,
    /// Lowercase 64-hex candidate identity digest bound to this run.
    pub candidate_digest: String,
    /// Named contract suite path implementing this probe.
    pub contract_suite: String,
    /// Named synthetic fixtures and/or canonical vectors exercised by this run.
    pub fixture_paths: Vec<String>,
    /// Schema/version pins exercised by this run (`component -> schema_version`).
    pub version_pins: BTreeMap<String, String>,
    /// Total executed cases (must be `>= 1`).
    pub cases_executed: usize,
    /// Skipped cases (must be `0`).
    pub cases_skipped: usize,
    /// Ignored cases (must be `0`).
    pub cases_ignored: usize,
    /// Failed cases (must be `0`).
    pub cases_failed: usize,
    /// Lowercase 64-hex SHA-256 proof digest of this retained run.
    pub proof_digest: String,
    /// Independently verified negative controls (must be non-empty; every entry must verify denial).
    pub negative_controls: Vec<NegativeControlProof>,
    /// Concise human-readable summary of verified observations.
    pub summary: String,
}

/// Returns the canonical map of pinned wire schema versions grounded in crate constants.
#[must_use]
pub fn default_canonical_version_pins() -> BTreeMap<String, VersionPin> {
    let entries = [
        ("bundle.v1", BUNDLE_FORMAT_VERSION, "g6-v1-compat"),
        ("bundle.v2", BUNDLE_V2_FORMAT_VERSION, "adr-0004-v2"),
        ("catalog.base", CATALOG_V2_FORMAT, "wesley-ir@0.4.0"),
        ("catalog.companion", EVIDENCE_CATALOG_V1_FORMAT, "adr-0002"),
        ("query_ir.v1", DATA_QUERY_IR_VERSION, "no-join-v1"),
        ("query_ir.v2", DATA_QUERY_IR_V2_VERSION, "opt-in-join-v2"),
        ("evidence_rules", DEFAULT_EVIDENCE_RULESET_VERSION, "rfc-10"),
        ("coverage_check", DEFAULT_COVERAGE_CHECK_VERSION, "rfc-10"),
        ("derivation_receipt", DERIVATION_RECEIPT_VERSION, "g0-v1"),
        (
            "checked_execution_receipt",
            CHECKED_EXECUTION_RECEIPT_VERSION,
            "rfc-10-ef08",
        ),
        ("join_receipt", JOIN_RECEIPT_VERSION, "rfc-11-v06"),
        (
            "join_disclosure_inventory",
            JOIN_DISCLOSURE_INVENTORY_VERSION,
            "rfc-11-v08",
        ),
        (
            "join_exam_ledger",
            PINNED_JOIN_EXAM_LEDGER_VERSION,
            "rfc-11-v09",
        ),
        ("release_policy", RELEASE_POLICY_VERSION, "rfc-12-dc01"),
        ("release_decision", RELEASE_DECISION_VERSION, "rfc-12-dc05"),
        ("disclosure_rules", DISCLOSURE_RULE_VERSION, "rfc-12-dc04"),
        (
            "disclosure_inventory",
            DISCLOSURE_INVENTORY_VERSION,
            "rfc-12-dc03",
        ),
        ("projected_claim", PROJECTED_CLAIM_VERSION, "rfc-12-dc02"),
        (
            "staged_byte_inventory",
            STAGED_BYTE_INVENTORY_VERSION,
            "rfc-12-dc02",
        ),
        (
            "child_carrier_inventory",
            CHILD_CARRIER_INVENTORY_VERSION,
            "rfc-13-pr07",
        ),
        (
            "publisher_store",
            PUBLISHER_STORE_FORMAT_VERSION,
            "rfc-12-dc06",
        ),
        (
            "managed_publish_config",
            PINNED_MANAGED_PUBLISH_CONFIG_VERSION,
            "rfc-12-dc08",
        ),
        (
            "managed_release_audit",
            MANAGED_GATE_AUDIT_VERSION,
            "rfc-12-dc08",
        ),
        ("release_checklist", RELEASE_CHECKLIST_VERSION, "z03-v1"),
        ("assertion_overlay", ASSERTION_OVERLAY_VERSION, "rfc-13-t01"),
        ("branch_receipt", BRANCH_RECEIPT_VERSION, "rfc-13-t04"),
        ("html_carrier", HTML_CARRIER_PROFILE_V1, "rfc-13-t06"),
        (
            "offline_reader_shell",
            HTML_OFFLINE_READER_SHELL_VERSION,
            "rfc-13-t08",
        ),
        (
            "replay_parity_report",
            PINNED_REPLAY_PARITY_REPORT_VERSION,
            "rfc-13-t12",
        ),
        (
            "local_provider_config",
            PINNED_LOCAL_PROVIDER_CONFIG_VERSION,
            "rfc-13-t13",
        ),
    ];

    entries
        .into_iter()
        .map(|(component, schema_version, tag)| {
            (
                component.to_owned(),
                VersionPin {
                    component: component.to_owned(),
                    schema_version: schema_version.to_owned(),
                    expected_digest_or_tag: tag.to_owned(),
                },
            )
        })
        .collect()
}

/// Validates that a string is a canonical lowercase 64-character hexadecimal SHA-256 digest.
#[must_use]
pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}
