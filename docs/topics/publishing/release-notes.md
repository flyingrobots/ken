---
title: "KEN Publishing Release Notes"
summary: "Release notes recording the opt-in managed CLI and workbench publication gate, safe defaults, and rollback guarantees."
type: reference
created: 2026-12-30T00:00:00-08:00
updated: 2026-12-30T00:00:00-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Publishing release notes

This page records additive release changes for KEN managed publication and its rollout boundaries (`ADR 0003`, `RFC 12`).

## Unreleased — opt-in managed release gate (`U13`, `DC08`)

KEN adds an opt-in managed publication path routing both `ken publish` and `ken-workbench` export actions through a single [`ManagedPublicationGate`](../../../crates/ken-bundle/src/publisher/gate/engine.rs) and [`PublisherDeliveryWorker`](../../../crates/ken-bundle/src/publisher/delivery/worker.rs). Existing offline inspection (`ken verify`, `ken ask`, `ken compare`, `ken reader`, `SqlTabSession`) stays distinct and unaffected.

| Change | Scope and contract | Rollout and rollback posture |
| --- | --- | --- |
| Single managed publication gate (`ManagedPublicationGate`) | Unifies `ken-cli` and `ken-workbench` delivery through `PublisherDeliveryWorker`, verifying a matching committed `DeliveryIntentRecord` before reporting success | Off by default (`ManagedGateConfig::disabled()`); enable only for approved deployments with trusted policy and durable `0o700` `PublisherStore` |
| Opt-in CLI adapter (`ken publish`) | Adds `ken publish submit`, `ken publish recover`, `ken publish rollback`, and `ken publish audit` under `ken.managed-publish-config/v1` with `O_NOFOLLOW \| O_NONBLOCK` bounded file I/O and atomic non-overwriting recipient delivery | Requires explicit `enabled: true`, publisher-only submitter credentials, and separate audit/operator credentials; `allowRestrictedAggregate` stays `false` until explicitly approved |
| Opt-in workbench adapter (`ManagedWorkbenchPublisher`) | Routes primary `.ken`/`.html` exports and all secondary download/copy/child buttons through `SqlTabSession::authorize_export` and the shared release gate | Stays `ManagedWorkbenchPublisher::disabled()` until configured; zero secondary export bypass |
| Uniform redacted refusals (`RELEASE_BLOCKED`) | Emits identical `RELEASE_BLOCKED` public responses and redacted public logs for `Deny`, `Review`, unauthorized submitters, disabled gates, and offline reader attempts while isolating detailed causes in `PrivilegedAuditLog` | Rollback via `ken publish rollback` or `rollback_as_operator` disables future handoff and preserves the entire exposure ledger and audit history |

_Table 1. Summary of the opt-in managed release option (`U13`, `DC08`). Contract verification lives in `crates/ken-cli/tests/ken_u13_contract.rs` (`ken_u13_contract::golden` and `ken_u13_contract::boundary`) with synthetic fixtures in `fixtures/publisher/dc08_managed_publication_cases.json`._

See the [managed publishing guide](README.md) for opt-in setup, operator recovery, rollback, and the offline reader boundary.

## Colophon

These release notes were written by Antigravity on 2026-12-30 and are pending human review.

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| Authors | James Ross, Antigravity |
| Anchors | `docs/topics/publishing/README.md`, `crates/ken-cli/tests/ken_u13_contract.rs`, `fixtures/publisher/dc08_managed_publication_cases.json` |
| Review status | Pending human review |

_Table 2. Documentation colophon for `docs/topics/publishing/release-notes.md`._

Unmanaged recipient copies already distributed outside KEN remain outside KEN control.
