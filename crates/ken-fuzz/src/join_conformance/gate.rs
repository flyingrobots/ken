//! V2 opt-in joined rehearsal capability gate, `J03`–`J08` conformance exam ledger,
//! and witness-matrix outcome classification (`RFC-11` §J08; `ADR-0002`; `V09`).
//!
//! Guarantees:
//! - Joined rehearsals are **OFF by default** (`enabled = false`); no default capability
//!   change occurs anywhere.
//! - V1 (`QueryIr` / `ken.exec/v1` / SQL parser) retains its explicit join refusal even
//!   when the opt-in v2 capability is unlocked.
//! - Unlocking the opt-in v2 joined rehearsal capability requires explicit opt-in PLUS a
//!   tamper-evident, complete `ken.join-conformance-exam/v1` ledger recording canonical
//!   `exam_index_digest`, `oracle_version`, deterministic seeds, resource limits, and
//!   passing verdicts for ALL SIX required probes (`J03`, `J04`, `J05`, `J06`, `J07`, `J08`).
//! - Withholding ANY probe (including `J07`), presenting any non-`Pass` verdict, or
//!   tampering with the exam index keeps the capability OFF and refuses gated rehearsal
//!   before scanning.
//! - Cleanly separates a **query refusal** (`WitnessMatrixCategory::QueryRefusal`) from
//!   a **correct answer that cannot be published** (`WitnessMatrixCategory::UnpublishableCorrectAnswer`).

use std::collections::BTreeMap;

use ken_canon::domain_digest_hex;
use ken_compiler::join_coverage::JoinWitnessVerifier;
use ken_compiler::parse_sql_to_ir;
use ken_compiler::trust::EvidenceVerifier;
use ken_exec::{JoinBranchOutcome, ParleyJoinBranchRequest, orchestrate_parley_join_branch};
use parley_vous_core::port::Filesystem;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use super::oracle::JOIN_ORACLE_VERSION;

/// Wire version string for the recorded `J03`–`J08` conformance exam ledger.
pub const JOIN_EXAM_LEDGER_VERSION: &str = "ken.join-conformance-exam/v1";

/// Canonical G0 digest domain for `ken.join-conformance-exam/v1` exam indices.
pub const JOIN_EXAM_LEDGER_DOMAIN: &str = "ken.join-conformance-exam/v1";

/// High-level witness matrix classification cleanly distinguishing query refusals from
/// correct answers that cannot be published (`RFC-11` §J07–§J08; `V09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessMatrixCategory {
    /// Query was refused before or during execution (missing/withheld key, duplicate
    /// right target, stale/missing witness, permit/capability refusal, budget exhaustion,
    /// or cancellation) with zero successful receipt.
    QueryRefusal,
    /// Query executed cleanly and matched the independent reference oracle, emitting a
    /// verified private receipt, but managed disclosure refused publication (`Deny` or
    /// `Review` yielding `RELEASE_BLOCKED` and `0` delivered public bytes).
    UnpublishableCorrectAnswer,
    /// Query executed cleanly and matched the independent reference oracle in private
    /// mode (no publication attempted).
    AdmittedPrivateExecution,
    /// Query executed cleanly, matched the independent reference oracle, and passed
    /// managed publication with non-zero delivered bytes.
    AdmittedAndPublishable,
}

/// Specific cause of a [`WitnessMatrixCategory::QueryRefusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinRefusalKind {
    /// Required join key column was absent/withheld (redaction is never SQL `NULL`).
    MissingOrWithheldKey,
    /// Forward `MANY_TO_ONE` join encountered duplicate right target keys.
    DuplicateRightTarget,
    /// Coverage witness was missing, stale, cut-skewed, or omitted a demanded key.
    StaleOrMissingWitness,
    /// Relationship permit, audience grant, v1 profile, or opt-in capability gate refused access.
    PermitOrCapabilityRefusal,
    /// Explicit execution resource budget (e.g., `maxDistinctKeys`) was exceeded.
    BudgetExhausted,
    /// Cooperative cancellation interrupted execution before completion.
    Cancelled,
}

/// Single auditable entry in the `J08` witness matrix separating query refusals from
/// unpublishable correct answers (`RFC-11` §J08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessMatrixEntry {
    /// Case identifier.
    pub case_id: String,
    /// Witness matrix category.
    pub category: WitnessMatrixCategory,
    /// Refusal cause (`Some` strictly for [`WitnessMatrixCategory::QueryRefusal`]).
    pub refusal_kind: Option<JoinRefusalKind>,
    /// Machine-readable execution error code, when refused at query time.
    pub error_code: Option<String>,
    /// Uniform public response code (e.g. `"RELEASE_BLOCKED"`), when routed through publisher.
    pub public_response_code: Option<String>,
    /// Canonical `ken.join-receipt/v1` digest (`None` on every [`WitnessMatrixCategory::QueryRefusal`]).
    pub receipt_digest: Option<String>,
    /// Whether the independent nested-loop oracle confirmed the answer (or expected refusal).
    pub oracle_matched: bool,
    /// Number of provider scans executed.
    pub scans_executed: usize,
    /// Public bytes delivered to recipient sink (`0` on every refusal or blocked publication).
    pub delivered_bytes: u64,
    /// Actionable summary detail.
    pub detail: String,
}

impl WitnessMatrixEntry {
    /// Returns the witness matrix category for this entry.
    #[must_use]
    pub const fn category(&self) -> WitnessMatrixCategory {
        self.category
    }

    /// Constructs a [`WitnessMatrixCategory::QueryRefusal`] entry (zero receipt, zero public bytes).
    #[must_use]
    pub fn query_refusal(
        case_id: impl Into<String>,
        refusal_kind: JoinRefusalKind,
        error_code: impl Into<String>,
        scans_executed: usize,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            category: WitnessMatrixCategory::QueryRefusal,
            refusal_kind: Some(refusal_kind),
            error_code: Some(error_code.into()),
            public_response_code: None,
            receipt_digest: None,
            oracle_matched: true,
            scans_executed,
            delivered_bytes: 0,
            detail: detail.into(),
        }
    }

    /// Constructs a [`WitnessMatrixCategory::UnpublishableCorrectAnswer`] entry (verified
    /// private receipt matching oracle, `RELEASE_BLOCKED`, and strictly `0` public bytes).
    #[must_use]
    pub fn unpublishable_correct_answer(
        case_id: impl Into<String>,
        receipt_digest: impl Into<String>,
        public_response_code: impl Into<String>,
        oracle_matched: bool,
        scans_executed: usize,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            category: WitnessMatrixCategory::UnpublishableCorrectAnswer,
            refusal_kind: None,
            error_code: None,
            public_response_code: Some(public_response_code.into()),
            receipt_digest: Some(receipt_digest.into()),
            oracle_matched,
            scans_executed,
            delivered_bytes: 0,
            detail: detail.into(),
        }
    }

    /// Constructs a [`WitnessMatrixCategory::AdmittedPrivateExecution`] entry.
    #[must_use]
    pub fn admitted_private(
        case_id: impl Into<String>,
        receipt_digest: impl Into<String>,
        oracle_matched: bool,
        scans_executed: usize,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            category: WitnessMatrixCategory::AdmittedPrivateExecution,
            refusal_kind: None,
            error_code: None,
            public_response_code: None,
            receipt_digest: Some(receipt_digest.into()),
            oracle_matched,
            scans_executed,
            delivered_bytes: 0,
            detail: detail.into(),
        }
    }
}

/// Required RFC 11 conformance probe identifiers gated before enabling v2 joined rehearsals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum JoinExamProbeId {
    /// J03: Versioned v2 IR gating and static relationship typecheck (zero scans on refusal).
    J03,
    /// J04: Complete left demand `K` and aligned right match coverage verification.
    J04,
    /// J05: Forward `Inner` and `Left` bounded execution, grain preservation, and receipts.
    J05,
    /// J06: Forward and reverse `Anti` join absence semantics and negative-evidence refusal.
    J06,
    /// J07: Branch-aware joined counterfactual re-admission and managed disclosure refusal.
    J07,
    /// J08: Independent nested-loop oracle, 36 permutations, cancellation/budget, and fuzz/shrink.
    J08,
}

impl JoinExamProbeId {
    /// Complete ordered list of all six required probes (`J03`–`J08`).
    pub const ALL: [Self; 6] = [
        Self::J03,
        Self::J04,
        Self::J05,
        Self::J06,
        Self::J07,
        Self::J08,
    ];

    /// Stable canonical string identifier for this probe.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::J03 => "J03",
            Self::J04 => "J04",
            Self::J05 => "J05",
            Self::J06 => "J06",
            Self::J07 => "J07",
            Self::J08 => "J08",
        }
    }
}

/// Verdict recorded for each required conformance probe (`docs/topics/verification/evidence-exam.md` §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinExamProbeVerdict {
    /// Probe ran on matching candidate identity with zero disagreements.
    Pass,
    /// Probe failed or recorded oracle disagreements.
    Fail,
    /// Probe was blocked by a missing prerequisite or refusal.
    Blocked,
    /// Probe was not executed (skips never inherit earlier results).
    Unrun,
}

/// Recorded evidence entry for one required probe in [`JoinConformanceExamLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinExamProbeRecord {
    /// Probe identifier (`J03`–`J08`).
    pub probe: JoinExamProbeId,
    /// Observed verdict (`Pass` required to unlock).
    pub verdict: JoinExamProbeVerdict,
    /// Lowercase 64-hex candidate identity digest bound to this probe run.
    pub candidate_digest: String,
    /// Lowercase 64-hex canonical digest of the probe's executed case evidence.
    pub case_digest: String,
    /// Number of cases verified by this probe (must be `> 0` for `Pass`).
    pub cases_executed: usize,
    /// Number of oracle or contract disagreements observed (must be `0` for `Pass`).
    pub disagreements: usize,
    /// Concise human-readable evidence summary.
    pub summary: String,
}

/// Explicit resource and shrinker limits recorded in every [`JoinConformanceExamLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinExamLimits {
    /// Maximum left scan rows permitted per case.
    pub max_left_scan_rows: usize,
    /// Maximum right scan rows permitted per case.
    pub max_right_scan_rows: usize,
    /// Maximum distinct join keys permitted per case.
    pub max_distinct_keys: usize,
    /// Maximum working memory bytes permitted per case.
    pub max_working_memory_bytes: usize,
    /// Maximum comparisons permitted per case.
    pub max_comparisons: u64,
    /// Maximum output rows permitted per case.
    pub max_output_rows: usize,
    /// Maximum shrinker iterations permitted when minimizing a disagreement.
    pub max_shrink_iterations: usize,
}

impl JoinExamLimits {
    /// Conservative frozen default limits for the `J08` conformance exam.
    pub const DEFAULT: Self = Self {
        max_left_scan_rows: 10_000,
        max_right_scan_rows: 10_000,
        max_distinct_keys: 10_000,
        max_working_memory_bytes: 16 * 1024 * 1024,
        max_comparisons: 1_000_000,
        max_output_rows: 10_000,
        max_shrink_iterations: 64,
    };

    const fn is_valid(&self) -> bool {
        self.max_left_scan_rows > 0
            && self.max_right_scan_rows > 0
            && self.max_distinct_keys > 0
            && self.max_working_memory_bytes > 0
            && self.max_comparisons > 0
            && self.max_output_rows > 0
            && self.max_shrink_iterations > 0
    }
}

impl Default for JoinExamLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Tamper-evident `J03`–`J08` conformance exam ledger (`ken.join-conformance-exam/v1`)
/// required to unlock the opt-in v2 joined rehearsal capability (`RFC-11` §J08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinConformanceExamLedger {
    /// Wire ledger version (must equal [`JOIN_EXAM_LEDGER_VERSION`]).
    pub version: String,
    /// Canonical lowercase 64-hex SHA-256 exam index digest over all semantic fields.
    pub exam_index_digest: String,
    /// Independent nested-loop oracle version (must equal [`JOIN_ORACLE_VERSION`]).
    pub oracle_version: String,
    /// Lowercase 64-hex candidate identity digest bound across all probes.
    pub candidate_digest: String,
    /// Base deterministic PRNG seed rendered as a decimal string for JCS safety.
    pub base_seed: String,
    /// Exact ordered list of deterministic fuzz seeds executed (decimal strings).
    pub fuzz_seeds: Vec<String>,
    /// Resource and shrinker limits enforced during the exam.
    pub limits: JoinExamLimits,
    /// Recorded probe verdicts keyed by [`JoinExamProbeId`].
    pub probes: BTreeMap<JoinExamProbeId, JoinExamProbeRecord>,
}

impl JoinConformanceExamLedger {
    /// Seals a new [`JoinConformanceExamLedger`] by computing its canonical
    /// `exam_index_digest` under [`JOIN_EXAM_LEDGER_DOMAIN`].
    ///
    /// Note: `seal` allows constructing partial or failing ledgers for audit reporting or
    /// negative gate testing; [`Self::verify`] enforces full completeness and passing verdicts.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCapabilityGateError`] if canonical digest computation fails.
    pub fn seal(
        candidate_digest: String,
        base_seed: u64,
        fuzz_seeds: Vec<String>,
        limits: JoinExamLimits,
        probes: BTreeMap<JoinExamProbeId, JoinExamProbeRecord>,
    ) -> Result<Self, JoinCapabilityGateError> {
        let mut ledger = Self {
            version: JOIN_EXAM_LEDGER_VERSION.to_owned(),
            exam_index_digest: String::new(),
            oracle_version: JOIN_ORACLE_VERSION.to_owned(),
            candidate_digest,
            base_seed: base_seed.to_string(),
            fuzz_seeds,
            limits,
            probes,
        };
        ledger.exam_index_digest = ledger.compute_exam_index_digest()?;
        Ok(ledger)
    }

    /// Recomputes the canonical G0 SHA-256 `exam_index_digest` over all semantic ledger fields.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCapabilityGateError::ExecutionFailed`] if canonical JCS framing fails.
    pub fn compute_exam_index_digest(&self) -> Result<String, JoinCapabilityGateError> {
        let payload = json!({
            "version": self.version,
            "oracleVersion": self.oracle_version,
            "candidateDigest": self.candidate_digest,
            "baseSeed": self.base_seed,
            "fuzzSeeds": self.fuzz_seeds,
            "limits": self.limits,
            "probes": self.probes,
        });
        domain_digest_hex(JOIN_EXAM_LEDGER_DOMAIN, &payload).map_err(|err| {
            JoinCapabilityGateError::ExecutionFailed {
                detail: format!("failed to compute canonical exam index digest: {err}"),
            }
        })
    }

    /// Verifies that this exam ledger is untampered, bound to `expected_candidate_digest`,
    /// uses the required independent oracle version, records valid seeds and limits, and
    /// carries passing verdicts with zero disagreements for ALL SIX probes (`J03`–`J08`).
    ///
    /// # Errors
    ///
    /// Returns a specific [`JoinCapabilityGateError`] variant on any missing probe,
    /// non-passing verdict, candidate mismatch, invalid limit, or tampered exam index.
    pub fn verify(&self, expected_candidate_digest: &str) -> Result<(), JoinCapabilityGateError> {
        if self.version != JOIN_EXAM_LEDGER_VERSION {
            return Err(JoinCapabilityGateError::InvalidVersion {
                found: self.version.clone(),
            });
        }
        if self.oracle_version != JOIN_ORACLE_VERSION {
            return Err(JoinCapabilityGateError::OracleVersionMismatch {
                expected: JOIN_ORACLE_VERSION.to_owned(),
                found: self.oracle_version.clone(),
            });
        }
        if !is_sha256_hex(expected_candidate_digest)
            || self.candidate_digest != expected_candidate_digest
        {
            return Err(JoinCapabilityGateError::CandidateDigestMismatch {
                expected: expected_candidate_digest.to_owned(),
                found: self.candidate_digest.clone(),
            });
        }
        if !self.limits.is_valid() {
            return Err(JoinCapabilityGateError::InvalidLimits);
        }
        if !is_decimal_u64(&self.base_seed)
            || self.fuzz_seeds.is_empty()
            || !self.fuzz_seeds.iter().all(|s| is_decimal_u64(s))
        {
            return Err(JoinCapabilityGateError::EmptySeeds);
        }
        let expected_index = self.compute_exam_index_digest()?;
        if self.exam_index_digest != expected_index {
            return Err(JoinCapabilityGateError::TamperedExamIndex {
                expected: expected_index,
                found: self.exam_index_digest.clone(),
            });
        }
        for probe in JoinExamProbeId::ALL {
            let Some(record) = self.probes.get(&probe) else {
                return Err(JoinCapabilityGateError::MissingRequiredProbe { probe });
            };
            if record.probe != probe {
                return Err(JoinCapabilityGateError::TamperedExamIndex {
                    expected: probe.as_str().to_owned(),
                    found: record.probe.as_str().to_owned(),
                });
            }
            if record.candidate_digest != expected_candidate_digest {
                return Err(JoinCapabilityGateError::CandidateDigestMismatch {
                    expected: expected_candidate_digest.to_owned(),
                    found: record.candidate_digest.clone(),
                });
            }
            if !is_sha256_hex(&record.case_digest) {
                return Err(JoinCapabilityGateError::TamperedExamIndex {
                    expected: "lowercase 64-hex caseDigest".to_owned(),
                    found: record.case_digest.clone(),
                });
            }
            if record.verdict != JoinExamProbeVerdict::Pass
                || record.cases_executed == 0
                || record.disagreements > 0
            {
                return Err(JoinCapabilityGateError::ProbeNotPassing {
                    probe,
                    verdict: record.verdict,
                    disagreements: record.disagreements,
                });
            }
        }
        Ok(())
    }
}

/// Typed errors returned when evaluating or invoking [`JoinedRehearsalCapabilityGate`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoinCapabilityGateError {
    /// Operator did not explicitly opt into the v2 joined rehearsal capability.
    #[error("v2 joined rehearsal capability is off by default; explicit opt-in is required")]
    OptInNotRequested,
    /// No `J03`–`J08` conformance exam ledger was supplied.
    #[error("missing J03-J08 conformance exam ledger; opt-in joined rehearsal remains off")]
    MissingExamLedger,
    /// Caller attempted to run a joined rehearsal while the capability gate is disabled.
    #[error("v2 joined rehearsal capability gate is disabled")]
    CapabilityDisabled,
    /// Exam ledger declared an unsupported wire version.
    #[error("unsupported exam ledger version `{found}`")]
    InvalidVersion {
        /// Observed wire version.
        found: String,
    },
    /// Exam ledger was produced by an unexpected oracle version.
    #[error("oracle version mismatch: expected `{expected}`, found `{found}`")]
    OracleVersionMismatch {
        /// Expected oracle version.
        expected: String,
        /// Observed oracle version.
        found: String,
    },
    /// Exam ledger or probe entry did not match the pinned candidate identity.
    #[error("candidate digest mismatch: expected `{expected}`, found `{found}`")]
    CandidateDigestMismatch {
        /// Expected candidate digest.
        expected: String,
        /// Observed candidate digest.
        found: String,
    },
    /// Exam ledger recorded zero or invalid resource limits.
    #[error("exam ledger limits must all be strictly positive")]
    InvalidLimits,
    /// Exam ledger recorded missing, empty, or non-decimal deterministic seeds.
    #[error("exam ledger must record valid decimal u64 base and non-empty fuzz seeds")]
    EmptySeeds,
    /// Stored `exam_index_digest` disagreed with the recomputed canonical digest.
    #[error("tampered exam index digest: expected `{expected}`, found `{found}`")]
    TamperedExamIndex {
        /// Recomputed expected digest.
        expected: String,
        /// Stored digest.
        found: String,
    },
    /// Required probe in `J03`–`J08` was omitted from the exam ledger.
    #[error("required conformance probe `{probe:?}` is missing from exam ledger")]
    MissingRequiredProbe {
        /// Missing probe identifier.
        probe: JoinExamProbeId,
    },
    /// Required probe did not record a clean passing verdict with zero disagreements.
    #[error(
        "required probe `{probe:?}` did not pass cleanly (verdict={verdict:?}, disagreements={disagreements})"
    )]
    ProbeNotPassing {
        /// Failing, blocked, or unrun probe identifier.
        probe: JoinExamProbeId,
        /// Observed verdict.
        verdict: JoinExamProbeVerdict,
        /// Disagreement count.
        disagreements: usize,
    },
    /// V1 profile and SQL parser always explicitly refuse joins regardless of v2 opt-in.
    #[error("v1 profile explicitly refuses JOIN: {detail}")]
    V1JoinExplicitlyRefused {
        /// Underlying v1 parser refusal message.
        detail: String,
    },
    /// Internal execution or harness failure inside a gated rehearsal helper.
    #[error("gated joined rehearsal execution error: {detail}")]
    ExecutionFailed {
        /// Diagnostic detail.
        detail: String,
    },
}

/// Decision returned by [`JoinedRehearsalCapabilityGate::evaluate_opt_in`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum JoinedRehearsalGateDecision {
    /// Explicit opt-in AND complete verified `J03`–`J08` exam ledger unlocked v2 joined rehearsals.
    Enabled(Box<JoinedRehearsalCapabilityGate>),
    /// Opt-in joined rehearsal remains OFF (`enabled = false`) for the stated fail-closed reason.
    Disabled {
        /// Exact reason the capability remains disabled.
        reason: JoinCapabilityGateError,
    },
}

/// Opt-in capability gate guarding v2 joined rehearsals behind a complete, verified
/// `J03`–`J08` conformance exam ledger (`RFC-11` §J08; `V09`).
///
/// Defaults to **OFF** (`enabled = false`). Never unlocks v1 SQL joins or automatic v1 upgrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedRehearsalCapabilityGate {
    enabled: bool,
    opt_in_requested: bool,
    candidate_digest: String,
    exam_ledger: Option<JoinConformanceExamLedger>,
}

impl Default for JoinedRehearsalCapabilityGate {
    fn default() -> Self {
        Self::disabled()
    }
}

impl JoinedRehearsalCapabilityGate {
    /// Constructs a disabled capability gate (the safe intermediate default state).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            opt_in_requested: false,
            candidate_digest: String::new(),
            exam_ledger: None,
        }
    }

    /// Evaluates whether the opt-in v2 joined rehearsal capability may be enabled for
    /// `expected_candidate_digest`.
    ///
    /// Keeps the capability OFF unless `opt_in_requested == true` AND `ledger` is `Some`
    /// AND `ledger.verify(expected_candidate_digest)` passes with all six `J03`–`J08`
    /// probes passing and an untampered `exam_index_digest`.
    pub fn evaluate_opt_in(
        opt_in_requested: bool,
        expected_candidate_digest: &str,
        ledger: Option<JoinConformanceExamLedger>,
    ) -> JoinedRehearsalGateDecision {
        if !opt_in_requested {
            return JoinedRehearsalGateDecision::Disabled {
                reason: JoinCapabilityGateError::OptInNotRequested,
            };
        }
        let Some(ledger) = ledger else {
            return JoinedRehearsalGateDecision::Disabled {
                reason: JoinCapabilityGateError::MissingExamLedger,
            };
        };
        if let Err(reason) = ledger.verify(expected_candidate_digest) {
            return JoinedRehearsalGateDecision::Disabled { reason };
        }
        JoinedRehearsalGateDecision::Enabled(Box::new(Self {
            enabled: true,
            opt_in_requested: true,
            candidate_digest: expected_candidate_digest.to_owned(),
            exam_ledger: Some(ledger),
        }))
    }

    /// Returns `true` strictly when opt-in was requested and verified by a complete `J03`–`J08` ledger.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns `true` if explicit opt-in was requested.
    #[must_use]
    pub const fn opt_in_requested(&self) -> bool {
        self.opt_in_requested
    }

    /// Borrows the verified candidate digest bound to this gate.
    #[must_use]
    pub fn candidate_digest(&self) -> &str {
        &self.candidate_digest
    }

    /// Borrows the verified `J03`–`J08` exam ledger when the gate is enabled.
    #[must_use]
    pub const fn exam_ledger(&self) -> Option<&JoinConformanceExamLedger> {
        self.exam_ledger.as_ref()
    }

    /// Confirms that the v1 SQL frontend remains explicitly closed to joins even when the
    /// opt-in v2 joined rehearsal capability is enabled.
    ///
    /// # Errors
    ///
    /// Always returns [`JoinCapabilityGateError::V1JoinExplicitlyRefused`] when `v1_sql`
    /// is properly refused by `ken_compiler::parse_sql_to_ir`, or
    /// [`JoinCapabilityGateError::ExecutionFailed`] if v1 unexpectedly accepted a join.
    pub fn assert_v1_join_refused(&self, v1_sql: &str) -> Result<(), JoinCapabilityGateError> {
        match parse_sql_to_ir(v1_sql) {
            Err(err) => Err(JoinCapabilityGateError::V1JoinExplicitlyRefused {
                detail: err.to_string(),
            }),
            Ok(_) => Err(JoinCapabilityGateError::ExecutionFailed {
                detail: "v1 SQL parser unexpectedly accepted a JOIN statement".to_owned(),
            }),
        }
    }

    /// Executes a v2 joined counterfactual branch rehearsal through `ken-exec` ONLY when
    /// this capability gate is enabled; refuses with [`JoinCapabilityGateError::CapabilityDisabled`]
    /// and zero provider scans when disabled.
    ///
    /// # Errors
    ///
    /// Returns [`JoinCapabilityGateError::CapabilityDisabled`] if `!self.is_enabled()`.
    pub fn execute_gated_join_branch(
        &self,
        fs: &impl Filesystem,
        root: &str,
        request: &ParleyJoinBranchRequest<'_>,
        evidence_verifier: &dyn EvidenceVerifier,
        match_verifier: &dyn JoinWitnessVerifier,
    ) -> Result<JoinBranchOutcome, JoinCapabilityGateError> {
        if !self.enabled {
            return Err(JoinCapabilityGateError::CapabilityDisabled);
        }
        Ok(orchestrate_parley_join_branch(
            fs,
            root,
            request,
            evidence_verifier,
            match_verifier,
        ))
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_decimal_u64(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}
