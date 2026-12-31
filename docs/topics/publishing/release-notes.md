---
title: "KEN Publishing Release Notes"
summary: "Release notes recording the opt-in managed CLI and workbench publication gate, Z03 release-checklist and disabled-rollout rehearsal, safe defaults, and rollback guarantees."
type: reference
created: 2026-12-30T00:00:00-08:00
updated: 2026-12-30T20:55:00-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Publishing release notes

This page records additive release changes for KEN managed publication, capability-matrix gating, and rollout boundaries (`ADR 0003`, `RFC 12`).

## Unreleased — release checklist and disabled-rollout rehearsal (`Z03`, `DC06`, `DC08`, `EF10`)

KEN adds an independent tamper-evident release checklist ([`ReleaseChecklist`](../../../crates/ken-bundle/src/publisher/rollout/checklist.rs), `ken.release-checklist/v1`), canonical version-pin catalog ([catalog.rs](../../../crates/ken-bundle/src/publisher/rollout/catalog.rs)), and operational failure rehearsal harness ([rehearsal.rs](../../../crates/ken-bundle/src/publisher/rollout/rehearsal.rs)) verifying that unverified capabilities stay disabled and operational failures stop publication with zero delivered bytes without erasing earlier exposures.

| Change | Scope and contract | Rollout and rollback posture |
| --- | --- | --- |
| Release checklist and capability matrix (`ken.release-checklist/v1`) | Maps all 34 probes (`EF01`–`EF10`, `J01`–`J08`, `DC01`–`DC08`, `PR01`–`PR08`) across 7 capability profiles to named contract suites, on-disk fixtures, pinned schema versions, ratified ADRs, and independently checked negative controls | Every new capability profile defaults to disabled (`ReleaseRolloutProfile::all_disabled()`); any missing proof, omitted required probe pin, skipped or ignored negative control, pin drift, or missing owner signoff blocks `ReleaseChecklist::evaluate_rollout`. `PublisherStore::enable_publication` does not read the checklist; operators evaluate it before enablement |
| Disabled-rollout and failure rehearsal ([rehearsal.rs](../../../crates/ken-bundle/src/publisher/rollout/rehearsal.rs) and [ken_z03_contract.rs](../../../crates/ken-bundle/tests/ken_z03_contract.rs)) | Spans `rehearsal.rs` (exercising real `verify_bundle` on legacy v1 `G6`, `PublisherStore`, and `ManagedPublicationGate`) and `ken_z03_contract.rs` (also exercising `ManagedJoinPublicationGate`, `ManagedChildPublisher`, and `ProtectedHistoryLedger`) under disabled gates, withdrawn authority, expired grants, superseded policies, lost domain heads, and missing ledger segments | Stops publication with `RELEASE_BLOCKED` and `0` delivered bytes while preserving 100% of surviving recorded exposures and keeping legacy v1 (`G6`) bundles readable unchanged |
| CI release-rehearsal gate and operational runbook | Adds an explicit `Z03` release-rehearsal gate step to [ci.yml](../../../.github/workflows/ci.yml) and documents the version support matrix, four-stage migration sequence, and incident runbook in [README.md](README.md) | Preserves the historical [G6 exam receipt](../verification/g6-exam-receipt.md); multi-provider joins, differential privacy, and default production enablement stay explicitly out of scope |

_Table 1. Summary of the `Z03` release-checklist gate and disabled-rollout rehearsal (`DC06`, `DC08`, `EF10`). Contract verification lives in `crates/ken-bundle/tests/ken_z03_contract.rs` (`ken_z03_contract::golden` and `ken_z03_contract::boundary`) with synthetic fixtures in `fixtures/publisher/z03_rollout_rehearsal_cases.json`._

The [managed publishing guide](README.md) names the candidate checklist procedure: run each cited suite, reject a missing or ignored named run, seal `ken.release-checklist/v1`, and call `ReleaseChecklist::evaluate_rollout`. `ken publish` has no checklist subcommand. Candidate-digest construction and proof-digest construction remain undefined, so a finished candidate exam is still blocked on those rules. Deployment approval for any enabled capability remains with the relevant data owner; no build unlocks production publication automatically.

## Unreleased — opt-in managed release gate (`U13`, `DC08`)

KEN adds an opt-in managed publication path routing both `ken publish` and `ken-workbench` export actions through a single [`ManagedPublicationGate`](../../../crates/ken-bundle/src/publisher/gate/engine.rs) and [`PublisherDeliveryWorker`](../../../crates/ken-bundle/src/publisher/delivery/worker.rs). Existing offline inspection (`ken verify`, `ken ask`, `ken compare`, `ken reader`, `SqlTabSession`) stays distinct and unaffected.

| Change | Scope and contract | Rollout and rollback posture |
| --- | --- | --- |
| Single managed publication gate (`ManagedPublicationGate`) | Unifies `ken-cli` and `ken-workbench` delivery through `PublisherDeliveryWorker`, verifying a matching committed `DeliveryIntentRecord` before reporting success | Off by default (`ManagedGateConfig::disabled()`); enable only for approved deployments with trusted policy and durable `0o700` `PublisherStore` |
| Opt-in CLI adapter (`ken publish`) | Adds `ken publish submit`, `ken publish recover`, `ken publish rollback`, and `ken publish audit` under `ken.managed-publish-config/v1` with `O_NOFOLLOW \| O_NONBLOCK` bounded file I/O and atomic non-overwriting recipient delivery | Requires explicit `enabled: true`, publisher-only submitter credentials, and separate audit/operator credentials; `allowRestrictedAggregate` stays `false` until explicitly approved |
| Opt-in workbench adapter (`ManagedWorkbenchPublisher`) | Routes primary `.ken`/`.html` exports and all secondary download/copy/child buttons through `SqlTabSession::authorize_export` and the shared release gate | Stays `ManagedWorkbenchPublisher::disabled()` until configured; zero secondary export bypass |
| Uniform redacted refusals (`RELEASE_BLOCKED`) | Emits identical `RELEASE_BLOCKED` public responses and redacted public logs for `Deny`, `Review`, unauthorized submitters, disabled gates, and offline reader attempts while isolating detailed causes in `PrivilegedAuditLog` | Rollback via `ken publish rollback` or `rollback_as_operator` disables future handoff and preserves the entire exposure ledger and audit history |

_Table 2. Summary of the opt-in managed release option (`U13`, `DC08`). Contract verification lives in `crates/ken-cli/tests/ken_u13_contract.rs` (`ken_u13_contract::golden` and `ken_u13_contract::boundary`) with synthetic fixtures in `fixtures/publisher/dc08_managed_publication_cases.json`._

See the [managed publishing guide](README.md) for opt-in setup, version support matrix, staged migration, incident runbook, operator recovery, rollback, and the offline reader boundary.

## Colophon

These release notes were updated by Composer on 2026-12-30 and are pending human review.

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| Authors | James Ross, Antigravity |
| Anchors | `docs/topics/publishing/README.md`, `crates/ken-cli/tests/ken_u13_contract.rs`, `crates/ken-bundle/tests/ken_z03_contract.rs`, `fixtures/publisher/dc08_managed_publication_cases.json`, `fixtures/publisher/z03_rollout_rehearsal_cases.json` |
| Review status | Pending human review |

_Table 3. Documentation colophon for `docs/topics/publishing/release-notes.md`._

Unmanaged recipient copies already distributed outside KEN remain outside KEN control.
