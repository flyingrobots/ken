---
title: "KEN Managed Publishing Guide"
summary: "Opt-in setup, single authorized handoff path, operator recovery and rollback, and the offline reader boundary for managed KEN publication."
type: reference
created: 2026-12-30T00:00:00-08:00
updated: 2026-12-30T00:00:00-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Managed publishing guide

Managed KEN publication routes both the opt-in `ken publish` CLI adapter and every `ken-workbench` export action through a single [`ManagedPublicationGate`](../../../crates/ken-bundle/src/publisher/gate/engine.rs) backed by [`PublisherDeliveryWorker`](../../../crates/ken-bundle/src/publisher/delivery/worker.rs) (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`). Managed delivery remains disabled by default until an owner configures trusted release policy, durable protected storage, and publisher-only submitter credentials.

## Single authorized handoff path

Both user-facing adapters keep existing export authorization (`SqlTabSession::authorize_export` in [sql_tab.rs](../../../crates/ken-workbench/src/sql_tab.rs)) and submit private staged candidates to the same transactional commit and reauthorized handoff worker. No secondary workbench export button or raw download path can bypass composition accounting, and every allowed export verifies that a matching committed `DeliveryIntentRecord` exists in `PublisherStore` before reporting success.

| Surface | Entry point | Refusal output | Privileged diagnostics |
| --- | --- | --- | --- |
| Opt-in CLI (`ken publish submit`) | `ManagedCliPublisher` in [adapter.rs](../../../crates/ken-cli/src/publish/adapter.rs) | Exact canonical JSON `{"code":"RELEASE_BLOCKED","status":"blocked"}` on stdout, exit code `1`, empty stderr, zero recipient file | Written only to restricted (`0o600`) audit log readable via `ken publish audit` |
| Opt-in workbench (`ManagedWorkbenchPublisher`) | Every [`WorkbenchExportAction`](../../../crates/ken-workbench/src/managed_publish.rs) (primary `.ken`/`.html` and all secondary download/copy/child actions) | `ManagedPublicResponse::Blocked { code: "RELEASE_BLOCKED" }`, `download_bytes_exposed = false`, HTML fallback `"RELEASE_BLOCKED"` | Written only to separated `PrivilegedAuditLog` requiring separate audit credential |
| Offline local inspection (`ken verify`, `ken ask`, `ken compare`, `ken reader`, `SqlTabSession`) | Read-only offline verification and local inspection | Distinct from managed release; zero authority to approve or deliver | Local inspection errors only; zero access to publisher ledger or privacy budget |

_Table 1. Managed publication adapters, uniform public refusal surfaces, and separation from offline local inspection. Both `Deny` and `Review` produce indistinguishable `RELEASE_BLOCKED` public responses with zero protected markers in output, logs, HTML, raw downloads, or temporary paths._

Because the atomic recipient file sink ([file_sink.rs](../../../crates/ken-bundle/src/publisher/gate/file_sink.rs)) performs zero filesystem writes until `PublisherDeliveryWorker` completes durable commit and live pre-handoff reauthorization, no earlier recipient-visible file or marker-bearing temp file exists before approval.

## Opt-in setup (`ken.managed-publish-config/v1`)

Managed publishing stays off until an operator initializes a protected `0o700` `PublisherStore` with trusted policy issuers, calls `PublisherStore::enable_publication`, and supplies an explicit `ken.managed-publish-config/v1` file parsed strictly by [config.rs](../../../crates/ken-cli/src/publish/config.rs). Restricted exact-sum publication (`ReleaseMode::RestrictedAggregate`) stays blocked even when managed publishing is enabled unless the operator additionally sets `allowRestrictedAggregate` to `true` and the bound `ken.release-policy/v1` approves the restricted aggregate risk model.

| Field | Type | Default and enforcement |
| --- | --- | --- |
| `version` | String | Must equal `"ken.managed-publish-config/v1"`; unknown fields, duplicate keys, and NUL bytes are rejected. |
| `enabled` | Boolean | Must be `true` to accept submissions; `false` keeps managed publishing off and returns `RELEASE_BLOCKED` before opening the store. |
| `storeRoot` | String | Filesystem path to the initialized `0o700` `PublisherStore`; symbolic links and non-directories are rejected. |
| `allowRestrictedAggregate` | Boolean | Defaults to `false`; explicit separate operator approval required before admitting `ReleaseMode::RestrictedAggregate`. |
| `authorizedSubmitters` | Object | Map of `submitterId` to publisher-only secret verified in constant time before disclosure evaluation to prevent untrusted probing. |
| `auditAccessSecret` | String (optional) | Separate privileged credential required by `ken publish audit` and `PrivilegedAuditLog::read_authorized` to read detailed refusal causes. |
| `operatorSecret` | String (optional) | Separate privileged credential required by `ken publish recover` and `ken publish rollback`. |

_Table 2. Required and optional fields of `ken.managed-publish-config/v1`. All secrets are wrapped in redacted `SubmitterSecret` values that omit `Serialize` and never appear in logs or audit records._

The illustrative configuration in Listing 1 shows an opt-in managed publishing config with restricted aggregates kept disabled (`false`) and separate credentials for submission, privileged audit inspection, and operator recovery or rollback.

```json
{
  "version": "ken.managed-publish-config/v1",
  "enabled": true,
  "storeRoot": "/var/lib/ken/protected-publisher-store",
  "allowRestrictedAggregate": false,
  "authorizedSubmitters": {
    "publisher.worker.primary": "replace-with-publisher-submitter-secret"
  },
  "auditAccessSecret": "replace-with-separate-audit-secret",
  "operatorSecret": "replace-with-separate-operator-secret"
}
```

_Listing 1. Illustrative `ken.managed-publish-config/v1` configuration file. Store this file with `0o600` permissions on the trusted publisher host and never embed it in recipient carriers._

Pass `--submitter-credential-file`, `--audit-credential-file`, and `--operator-credential-file` pointing to `0o600` regular files rather than shell arguments; `ken publish` opens every input under `O_NOFOLLOW | O_NONBLOCK`, rejects symlinks and FIFOs, enforces explicit byte ceilings, and refuses to overwrite existing recipient output files.

## Operator recovery, audit, and rollback

> [!WARNING]
> `ken publish rollback` disables future managed handoff on the protected store (`publication_enabled = false`) for all connected workers until an operator explicitly re-enables publication. Always confirm rollback scope, keep the `0o700` store directory intact, and verify the returned `preservedExposureCount` rather than deleting or truncating ledger files.

Operators recover interrupted handoffs, inspect privileged refusal causes, and execute rollback through authenticated operator subcommands backed by `PublisherDeliveryWorker::open_and_reconcile` and `PublisherStore::disable_publication`.

1. Inspect pending, interrupted, and ambiguous intents after restart with `ken publish recover`; verify `committedGeneration`, `totalExposureCount`, and every `uncommittedTrailingCommits` entry before retrying any handoff.
2. If an abrupt host crash (`SIGKILL` or power loss) left either `<storeRoot>/store.lock` or a per-intent handoff lock (`<storeRoot>/locks/intent-*.lock`, which can remain alone after a `SIGKILL` during sink I/O) behind, first confirm that no writer or delivery worker process remains alive, then invoke `PublisherStore::break_stale_lock` (which removes both lock types) before running recovery.
3. Inspect detailed refusal causes (`release_denied`, `release_review_required`, `unauthorized_submitter`, `reauthorization_blocked`) only with the separate audit credential via `ken publish audit`.
4. To stop managed delivery immediately during an incident or rollback, run `ken publish rollback`; future submissions through both CLI and workbench immediately return `RELEASE_BLOCKED` with zero delivered bytes while every previously committed exposure, decision, and audit record stays preserved on disk.

The illustrative commands in Listing 2 run operator recovery, privileged audit inspection, and rollback using fail-loud environment variables.

```bash
PUB_CONFIG="${PUB_CONFIG:?set PUB_CONFIG to a ken.managed-publish-config/v1 JSON file}"
OP_CRED="${OP_CRED:?set OP_CRED to the operator credential file}"
AUDIT_CRED="${AUDIT_CRED:?set AUDIT_CRED to the separate audit credential file}"
AUDIT_LOG="${AUDIT_LOG:?set AUDIT_LOG to the restricted privileged audit JSONL file}"

ken publish recover --config "$PUB_CONFIG" --operator-credential-file "$OP_CRED"
ken publish audit --config "$PUB_CONFIG" --audit-credential-file "$AUDIT_CRED" --audit-log "$AUDIT_LOG"
ken publish rollback --config "$PUB_CONFIG" --operator-credential-file "$OP_CRED"
```

_Listing 2. Illustrative operator recovery, privileged audit inspection, and rollback commands. Never delete exposure ledger files during rollback._

Preserving the exposure ledger across rollback guarantees that re-enabling publication later cannot forget prior audience disclosures (`ADR 0003`).

## Offline reader boundary

An offline reader (`ken.shell-offline-reader/v1`, `ken verify`, `ken ask`, `ken compare`, or `ken reader`) may inspect and replay an already delivered carrier and display historical statements embedded in it, but has zero authority to approve a new publication, override a refusal, or spend a shared privacy budget (`RFC 12` §6). `ManagedPublicationGate` unconditionally refuses any `AdapterInterface::OfflineReader` submission with `RELEASE_BLOCKED` and records `offline_reader_authority_refused` in privileged audit storage without modifying the store.

Unmanaged copies already held by recipients are outside KEN control and have no planned enforcement; revoking future access or rolling back managed publishing stops future handoff only and cannot retract previously delivered files.

## Colophon

This reference page was written by Antigravity on 2026-12-30 and is pending human review.

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| Authors | James Ross, Antigravity |
| Anchors | `crates/ken-bundle/src/publisher/gate/`, `crates/ken-workbench/src/managed_publish.rs`, `crates/ken-cli/src/publish/`, `crates/ken-cli/src/publish_cmd.rs`, `crates/ken-cli/tests/ken_u13_contract.rs`, `fixtures/publisher/dc08_managed_publication_cases.json` |
| Review status | Pending human review |

_Table 3. Documentation colophon for `docs/topics/publishing/README.md`._

Keep managed publishing disabled until trusted policy, protected storage, and the full release exam are in place for the target deployment.
