---
title: "KEN Managed Publishing Guide"
summary: "Opt-in setup, version support matrix, staged migration, incident runbook, operator recovery and rollback, and the offline reader boundary for managed KEN publication."
type: reference
created: 2026-12-30T00:00:00-08:00
updated: 2026-12-31T04:55:00Z
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Managed publishing guide

Managed KEN publication routes both the opt-in `ken publish` CLI adapter and every `ken-workbench` export action through a single [`ManagedPublicationGate`](../../../crates/ken-bundle/src/publisher/gate/engine.rs) backed by [`PublisherDeliveryWorker`](../../../crates/ken-bundle/src/publisher/delivery/worker.rs) (`RFC 12` §6, `ADR 0003`, `DC08`, `U13`). Every new capability profile remains disabled by default until an owner verifies the independent [`ReleaseChecklist`](../../../crates/ken-bundle/src/publisher/rollout/checklist.rs) (`ken.release-checklist/v1`, `Z03`), configures trusted release policy, initializes durable protected storage, and supplies publisher-only submitter credentials.

## Single authorized handoff path

Both user-facing adapters keep existing export authorization (`SqlTabSession::authorize_export` in [sql_tab.rs](../../../crates/ken-workbench/src/sql_tab.rs)) and submit private staged candidates to the same transactional commit and reauthorized handoff worker. No secondary workbench export button or raw download path can bypass composition accounting, and every allowed export verifies that a matching committed `DeliveryIntentRecord` exists in `PublisherStore` before reporting success.

| Surface | Entry point | Refusal output | Privileged diagnostics |
| --- | --- | --- | --- |
| Opt-in CLI (`ken publish submit`) | `ManagedCliPublisher` in [adapter.rs](../../../crates/ken-cli/src/publish/adapter.rs) | Exact canonical JSON `{"code":"RELEASE_BLOCKED","status":"blocked"}` on stdout, exit code `1`, empty stderr, zero recipient file | Written only to restricted (`0o600`) audit log readable via `ken publish audit` |
| Opt-in workbench (`ManagedWorkbenchPublisher`) | Every [`WorkbenchExportAction`](../../../crates/ken-workbench/src/managed_publish.rs) (primary `.ken`/`.html` and all secondary download/copy/child actions) | `ManagedPublicResponse::Blocked { code: "RELEASE_BLOCKED" }`, `download_bytes_exposed = false`, HTML fallback `"RELEASE_BLOCKED"` | Written only to separated `PrivilegedAuditLog` requiring separate audit credential |
| Offline local inspection (`ken verify`, `ken ask`, `ken compare`, `ken reader`, `SqlTabSession`) | Read-only offline verification and local inspection | Distinct from managed release; zero authority to approve or deliver | Local inspection errors only; zero access to publisher ledger or privacy budget |

_Table 1. Managed publication adapters, uniform public refusal surfaces, and separation from offline local inspection. Both `Deny` and `Review` produce indistinguishable `RELEASE_BLOCKED` public responses with zero protected markers in output, logs, HTML, raw downloads, or temporary paths._

Because the atomic recipient file sink ([file_sink.rs](../../../crates/ken-bundle/src/publisher/gate/file_sink.rs)) performs zero filesystem writes until `PublisherDeliveryWorker` completes durable commit and live pre-handoff reauthorization, no earlier recipient-visible file or marker-bearing temp file exists before approval.

## Version support matrix

All additive capabilities pin exact wire schemas and stay disabled by default (`CapabilityProfile::default_enabled() == false`) so legacy v1 (`G6`) investigation bundles remain readable unchanged across every staged rollout and rollback ([catalog.rs](../../../crates/ken-bundle/src/publisher/rollout/catalog.rs)).

| Component | Pinned schema version | Default rollout state | Rollback and compatibility behavior |
| --- | --- | --- | --- |
| Legacy portable bundle (v1) | `ken.investigation-bundle/v1` | Preserved historical baseline ([g6-exam-receipt.md](../verification/g6-exam-receipt.md)) | Remains readable and verifiable unchanged during every disabled rollout or rollback |
| Portable bundle (v2) and HTML carriers | `ken.investigation-bundle/v2`, `ken.html-carrier/v1`, `ken.shell-offline-reader/v1` | Disabled by default (`private_offline_source_replay`) | Disable HTML or branch targets independently; keep read-only v1 import intact |
| Base catalog and evidence companion | `wesley-data-catalog/v2`, `ken.evidence-catalog/v1` | Disabled by default (`evidence_backed_execution`, `structural_interchange`) | Pin both digests together; roll back by selecting an earlier approved catalog pair |
| Query IR (v1 vs v2) | `data-query-ir/v1` (no joins), `data-query-ir/v2` (bounded Silver equijoin) | `v1` refuses joins; `v2` disabled by default (`joined_execution`, `joined_scenario_and_export`) | Disable v2 independently without altering v1 refusal semantics |
| Release policy, decision, and store | `ken.release-policy/v1`, `ken.release-decision/v1`, `ken.publisher-store/v1` | Disabled by default (`managed_delivery`, `publication_enabled = false`) | Disable publication while preserving 100% of committed exposures and audit history |
| Managed gate config and audit | `ken.managed-publish-config/v1`, `ken.managed-release-audit/v1` | `enabled: false`, `allowRestrictedAggregate: false` | Set `enabled: false` or run `ken publish rollback`; zero delivered bytes on refusal |
| Release checklist and rehearsal report | `ken.release-checklist/v1`, `ken.rollout-rehearsal-report/v1` | Manual prerequisite before enabling any profile (`Z03`); `PublisherStore::enable_publication` and `ManagedPublicationGate::new` do not read the checklist | Any missing probe, skipped negative control, pin drift, or missing signoff blocks `ReleaseChecklist::evaluate_rollout` |
| Connected local reader | `ken.local-provider-config/v1` | Disabled by default (`connected_reader`) | Disable local provider connection while preserving pinned offline attachments |

_Table 2. Canonical version support matrix pinned by `default_canonical_version_pins()` in [catalog.rs](../../../crates/ken-bundle/src/publisher/rollout/catalog.rs). Multi-provider joins, differential privacy, and default production enablement remain explicitly out of scope._

Every capability enablement request must match the exact pinned schema versions in Table 2 and carry explicit release or data-owner signoff alongside verified negative controls.

## Opt-in setup (`ken.managed-publish-config/v1`)

Managed publishing stays off until an operator initializes a protected `0o700` `PublisherStore` with trusted policy issuers, completes the candidate checklist procedure below for the target candidate, calls `PublisherStore::enable_publication`, and supplies an explicit `ken.managed-publish-config/v1` file parsed strictly by [config.rs](../../../crates/ken-cli/src/publish/config.rs). `PublisherStore::enable_publication` sets `publication_enabled` and does not read the checklist. Restricted exact-sum publication (`ReleaseMode::RestrictedAggregate`) stays blocked even when managed publishing is enabled unless the operator additionally sets `allowRestrictedAggregate` to `true` and the bound `ken.release-policy/v1` approves the restricted aggregate risk model.

| Field | Type | Default and enforcement |
| --- | --- | --- |
| `version` | String | Must equal `"ken.managed-publish-config/v1"`; unknown fields, duplicate keys, and NUL bytes are rejected. |
| `enabled` | Boolean | Must be `true` to accept submissions; `false` keeps managed publishing off and returns `RELEASE_BLOCKED` before opening the store. |
| `storeRoot` | String | Filesystem path to the initialized `0o700` `PublisherStore`; symbolic links and non-directories are rejected. |
| `allowRestrictedAggregate` | Boolean | Defaults to `false`; explicit separate operator approval required before admitting `ReleaseMode::RestrictedAggregate`. |
| `authorizedSubmitters` | Object | Map of `submitterId` to publisher-only secret verified in constant time before disclosure evaluation to prevent untrusted probing. |
| `auditAccessSecret` | String (optional) | Separate privileged credential required by `ken publish audit` and `PrivilegedAuditLog::read_authorized` to read detailed refusal causes. |
| `operatorSecret` | String (optional) | Separate privileged credential required by `ken publish recover` and `ken publish rollback`. |

_Table 3. Required and optional fields of `ken.managed-publish-config/v1`. All secrets are wrapped in redacted `SubmitterSecret` values that omit `Serialize` and never appear in logs or audit records._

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

## Staged migration

Enable new capabilities incrementally on a staging build first. `ken_z03_contract` is the fixture rehearsal for the checklist verifier and disabled-rollout harness; passing it does not prove a target candidate. Before requesting data-owner signoff, follow the candidate checklist procedure below for that candidate. Deployment approval remains with the relevant data owner; no build or exam packet enables production publication by default.

| Stage | Enabled capabilities | Required exit gate before advancing | Safe fallback state |
| --- | --- | --- | --- |
| Stage 0 — Legacy baseline | Legacy v1 (`G6`) offline bundles only; all 7 new profiles disabled | Verify legacy v1 bundles load and pass `verify_bundle` unchanged | Stay on v1 baseline (`ReleaseRolloutProfile::all_disabled()`) |
| Stage 1 — Dark-launch store and checklist | Protected `0o700` `PublisherStore` initialized with `publication_enabled = false` and `enabled = false` | Run `ken_z03_contract::golden` and `ken_z03_contract::boundary`; verify every required probe has an independent `VerifiedDenial` negative control | All submissions return `RELEASE_BLOCKED` with zero delivered bytes |
| Stage 2 — Public or full-disclosure opt-in | `evidence_backed_execution`, `private_offline_source_replay`, and `managed_delivery` (`allowRestrictedAggregate = false`) | Complete `EF01`–`EF10`, `J01`, `DC01`–`DC08`, `PR01`–`PR07`, matching version pins, and recorded owner signoff | Run `ken publish rollback` while keeping 100% of committed exposures |
| Stage 3 — Restricted aggregates and opt-in joins | Separate opt-in for `allowRestrictedAggregate = true`, `joined_execution`, `joined_scenario_and_export`, or `connected_reader` | Complete `J01`–`J08` (including `J07` disclosure and `V09` exam ledger) or `PR08`, plus explicit data-owner risk-model approval; `joined_scenario_and_export` also requires `joined_execution` to be enabled and signed off | Disable v2 joins or restricted sums independently without touching earlier exposures |

_Table 4. Four-stage migration sequence from the legacy v1 baseline to opt-in managed publication and bounded joins. Every incomplete stage stays closed without erasing recorded exposures._

Never advance a stage on an aggregate green CI summary alone. For the target candidate, run the named contract suites cited by the checklist, reject any missing named run or any named run skipped by `#[ignore]`, including a reason string, spaced attribute, `cfg_attr`, an ignore attribute separated from `#[test]` by a blank line, or an inner `#![ignore]` inside a function-style named run. Match the cited module or function name on identifier boundaries, so a longer name that only shares the cited prefix is a different run. Then seal the retained records into `ken.release-checklist/v1` and call `ReleaseChecklist::evaluate_rollout`. Confirm zero skipped probes, zero ignored negative controls, zero version-pin mismatches, and explicit owner signoff for each requested profile. Only after that evaluation passes may an operator call `PublisherStore::enable_publication` or attach an enabled managed gate. Reject the ignore forms named in this paragraph. Other ways a test can fail to run stay outside that list.

## Candidate checklist procedure

A target candidate is examined with the library types in [`checklist.rs`](../../../crates/ken-bundle/src/publisher/rollout/checklist.rs) and [`catalog.rs`](../../../crates/ken-bundle/src/publisher/rollout/catalog.rs). `ken publish` accepts only `submit`, `recover`, `rollback`, and `audit`. The repository leaves candidate-digest construction undefined, and it leaves proof-digest construction undefined. Until those rules exist, an operator can run the cited suites and name the record fields, and the candidate exam remains unbound to a constructed candidate digest or proof digest.

`ReleaseChecklist::seal` takes `candidate_digest` as an input `String`. `ReleaseChecklist::verify_integrity` checks that the expected candidate digest is 64 lowercase hexadecimal characters and matches the checklist’s `candidateDigest`. It independently recomputes `checklistIndexDigest` over the sealed records. Rollout evaluation checks the `candidateDigest` of each required probe run against the expected candidate digest. No command in this repository computes the candidate digest, and no document names the bytes that are hashed. The Z03 fixture value `a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90` is a rehearsal constant. A Git commit id is a different identifier. Record a supplied 64-hex string only together with the statement that its construction rule is undefined.

The probe catalog is `probeCatalog` in [`fixtures/publisher/z03_rollout_rehearsal_cases.json`](../../../fixtures/publisher/z03_rollout_rehearsal_cases.json). It names 34 probes. Each entry cites `contractSuite`. The golden named run for that suite is the file stem plus `::golden`. Each negative control cites `suiteName` and `testName`. Some negative controls live in a different suite from the probe's contract suite, including `ken_z03_contract::boundary`, `ken_t04_contract::boundary`, and `ken_t06_contract::boundary`.

`inspect_named_run` is a private helper in [`ken_z03_contract.rs`](../../../crates/ken-bundle/tests/ken_z03_contract.rs). The Z03 fixture rehearsal calls it on the current checkout. `ReleaseChecklist::evaluate_rollout` reads the sealed records and does not re-read suite source. Passing `ken_z03_contract` therefore does not prove that a target candidate's suites ran.

Run each cited suite from the repository root. A contract path `crates/<crate>/tests/<stem>.rs` uses this command shape. The `ken_f02_contract` run below was executed on this checkout and reported 18 passed, 0 failed, and 0 ignored. The other cited suites use the same shape and were not all re-executed for this page.

```bash
cargo test -p ken-compiler --test ken_f02_contract --locked -- --nocapture
cargo test -p ken-compiler --test ken_f02_contract --locked -- --ignored --list
cargo test -p ken-compiler --test ken_f02_contract --locked -- ken_f02_contract::golden::
```

_Listing 2. Observed `cargo test` commands for the cited `ken_f02_contract` suite, including the ignored-test listing and the module golden filter. The full suite reported 18 passed, 0 failed, and 0 ignored. The ignored listing printed `0 tests, 0 benchmarks`. The module filter ran 8 golden tests._

Reject the suite when the command exits nonzero, when any test fails, when the command runs zero tests, or when the ignored listing names the cited golden run or a cited negative-control run. A module named run and a function-style named run need different filters. `cargo test -p ken-compiler --test ken_f02_contract --locked -- ken_f02_contract::golden::` ran 8 tests and passed. Keep the trailing `::` to exclude sibling modules such as `golden_helper`. Check the reported test paths start with the full cited module prefix because the runner uses substring matching. Adding `--exact` to that module name ran 0 tests and still exited 0, so a zero-test result is a rejection. This function-style command was executed and reported `ken_t02_contract::golden` passed:

```bash
cargo test -p ken-history --test ken_t02_contract --locked -- ken_t02_contract::golden --exact
```

_Listing 3. Observed exact filter for the function-style named run `ken_t02_contract::golden`._

Also read the cited source. Reject a missing named run. Reject an ignore attribute on that run, including `#[ignore]`, `#[ignore = "reason"]`, `#[ignore="reason"]`, `#[ ignore ]`, `#[cfg_attr(..., ignore)]`, an ignore separated from `#[test]` by a blank line, and an inner `#![ignore]` inside a function-style run. A comment that contains the same text is not an ignore attribute. A live neighbor whose name only starts with the cited name does not satisfy the cited run.

Build one `RetainedProbeRun` per probe from the observed run. JSON field names are camelCase. `evaluate_rollout` requires `verdict` `pass`, a `candidateDigest` equal to the expected candidate digest supplied to `evaluate_rollout`, a non-empty `contractSuite`, non-empty `fixturePaths`, a non-empty `summary`, `casesExecuted` of at least 1, and zero skipped, ignored, and failed cases. Keep `checklistIndexDigest` and each `proofDigest` separate from `candidateDigest`. Each negative control requires `verdict` `verified_denial`, at least one refusal case, zero unexpected allows, zero delivered bytes on refusal, and a lowercase 64-hex `proofDigest`. The library checks that digest shape. It does not define which bytes produce `proofDigest` or a negative-control `proofDigest`. The fixture proof digests are rehearsal constants.

| Field | Recorded from |
| --- | --- |
| `probe` | Probe id from the catalog entry |
| `verdict` | `pass` only when the cited suite command and the named-run checks above succeed |
| `candidateDigest` | The supplied 64-hex candidate string, whose construction rule is undefined |
| `contractSuite` | Catalog `contractSuite` path |
| `fixturePaths` | Catalog `fixturePaths` |
| `versionPins` | Catalog pins. `evaluate_rollout` compares each recorded schema version with the expected pin map passed by the caller |
| `casesExecuted`, `casesSkipped`, `casesIgnored`, `casesFailed` | Counts from the suite command |
| `proofDigest` | A lowercase 64-hex value; construction is undefined |
| `negativeControls` | One `NegativeControlProof` per catalog control, with observed denial counts |
| `summary` | Short statement of what the suite command and named-run checks observed |

_Table 5. `RetainedProbeRun` fields an operator fills from an observed candidate run. Fixture constants are rehearsal inputs for `ken_z03_contract`._

Seal the checklist with `ReleaseChecklist::seal`. The legacy anchor is `LegacyV1ReceiptAnchor`: `receiptDocPath`, `bundleFormatVersion` pinned to `ken.investigation-bundle/v1`, and `manifestDigest` of the verified v1 regression bundle. Pass `RatifiedAdrId::ALL` and `default_canonical_version_pins()`. `seal` computes `checklistIndexDigest`. It accepts a partial checklist. `evaluate_rollout` enforces the full gates.

The listing shows the library calls with record assembly omitted. Preserve the independently supplied candidate digest for evaluation. Pass a clone to `seal`, which takes ownership.

```rust
use std::collections::{BTreeMap, BTreeSet};
use ken_bundle::publisher::{
    default_canonical_version_pins, LegacyV1ReceiptAnchor, RatifiedAdrId, ReleaseChecklist,
    ReleaseRolloutProfile, RetainedProbeRun,
};

let checklist = ReleaseChecklist::seal(
    candidate_digest.clone(),
    legacy_v1_anchor,
    RatifiedAdrId::ALL.into_iter().collect::<BTreeSet<_>>(),
    default_canonical_version_pins(),
    probe_runs,
)?;
let evaluation = checklist.evaluate_rollout(
    &requested,
    &candidate_digest,
    &default_canonical_version_pins(),
);
```

_Listing 4. Illustrative `ReleaseChecklist::seal` and `ReleaseChecklist::evaluate_rollout` calls. `requested` is a `ReleaseRolloutProfile`; an enabled profile needs `CapabilityProfileRequest::opt_in` and a non-empty owner signoff reference._

Require `evaluation.overall_verdict` to be `Passed` for the requested profiles before asking the data owner for deployment approval. The repository defines no data-owner packet schema. The records an operator can hand over are the sealed checklist JSON from `ReleaseChecklist`, the `RolloutGateEvaluation`, the candidate digest string, and the cargo transcripts. That handoff does not approve deployment. `PublisherStore::enable_publication` still does not read those records.

| Gap | What the repository currently defines |
| --- | --- |
| Candidate digest | Lowercase 64-hex shape and equality across the checklist and probe runs. No construction rule and no computing command. |
| Proof digest | Lowercase 64-hex shape on each probe run and negative control. No construction rule. |
| Checklist command | `ken publish` has no seal, evaluate, or enable subcommand. The calls are library functions. |
| Named-run inspection | `inspect_named_run` is private to the Z03 test. Operators use the suite command, the ignored listing, and the source checks above. |
| Evaluation scope | `evaluate_rollout` checks sealed records. It does not re-execute suites or re-read their source. |
| Enablement | `enable_publication` sets `publication_enabled` and does not read the checklist. |

_Table 6. Remaining gaps between the shipped library and a finished candidate exam. These gaps stay open until the repository defines the missing rules or commands._

The candidate exam stays incomplete while the digest rules are undefined. Suite commands, named-run rejection, record fields, and the seal and evaluate calls above are the executable steps the current library supports.

## Incident runbook and operator recovery

> [!WARNING]
> `ken publish rollback` disables future managed handoff on the protected store (`publication_enabled = false`) for all connected workers until an operator explicitly re-enables publication. Always confirm rollback scope, keep the `0o700` store directory intact, and verify the returned `preservedExposureCount` rather than deleting or truncating ledger files.

Table 7 maps the four primary operational failure modes rehearsed by `Z03` ([rehearsal.rs](../../../crates/ken-bundle/src/publisher/rollout/rehearsal.rs)) to their immediate fail-closed behavior and operator recovery steps.

| Incident scenario | Immediate fail-closed behavior | Operator response and recovery |
| --- | --- | --- |
| Emergency stop or disabled publisher (`enabled = false` / `publication_enabled = false`) | `ManagedPublicationGate`, `ManagedJoinPublicationGate`, and `ManagedChildPublisher` emit `RELEASE_BLOCKED` and `0` delivered bytes | Run `ken publish rollback`, verify `preservedExposureCount`, confirm legacy v1 bundles remain readable, and re-enable only after root-cause signoff |
| Withdrawn authority (revoked issuer, expired grant, or superseded policy digest) | Fresh submissions and retries of earlier committed intents block with `RELEASE_BLOCKED` and `0` delivered bytes | Revoke the issuer (`revoke_trusted_issuer`) or supersede the policy (`update_policy`), inspect `ken publish audit`, and re-evaluate under a newly issued policy without altering earlier exposures |
| Lost domain head, missing ledger partition, missing overlap history, or deleted `tx/` segment | `resolve_history_snapshot` returns `Review` and `PublisherStore` fails closed with `IntegrityViolation` / `RELEASE_BLOCKED` and `0` delivered bytes | For intact-store history gaps, run `ken publish rollback` to disable publication while preserving surviving domains and audit logs. For corrupted stores or deleted `tx/` segments (where `ken publish rollback` fails with `STORE_ERROR` because `PublisherStore::open` verifies store integrity first), stop or disable every running workbench publisher and CLI worker before restoration, keep them stopped until `ken publish rollback` succeeds, set `"enabled": false` in `ken.managed-publish-config/v1`, preserve surviving store files and audit logs, restore verified backups against recorded watermarks, and run `ken publish recover` and `ken publish rollback` once store integrity is restored |
| Abrupt host crash leaving stale locks (`store.lock` or `locks/intent-*.lock`) | New writers refuse to contend over an active lock; interrupted intents remain recorded as potentially seen | Confirm no writer or delivery worker process remains alive, run `PublisherStore::break_stale_lock`, then run `ken publish recover` to reconcile every pending or ambiguous intent |

_Table 7. Incident response matrix for disabled rollout, withdrawn authority, missing policy or ledger history, and crash recovery (`DC06`, `DC07`, `DC08`, `EF10`, `Z03`). Every failure mode stops new handoff with zero bytes and preserves surviving exposure history._

Operators execute reconciliation, privileged audit inspection, and rollback through authenticated subcommands backed by `PublisherDeliveryWorker::open_and_reconcile` and `PublisherStore::disable_publication`.

1. Inspect pending, interrupted, and ambiguous intents after restart with `ken publish recover`; verify `committedGeneration`, `totalExposureCount`, and every `uncommittedTrailingCommits` entry before retrying any handoff.
2. If an abrupt host crash (`SIGKILL` or power loss) left either `<storeRoot>/store.lock` or a per-intent handoff lock (`<storeRoot>/locks/intent-*.lock`, which can remain alone after a `SIGKILL` during sink I/O) behind, first confirm that no writer or delivery worker process remains alive, then invoke `PublisherStore::break_stale_lock` (which removes both lock types) before running recovery.
3. Inspect detailed refusal causes (`release_denied`, `release_review_required`, `unauthorized_submitter`, `reauthorization_blocked`, `delivery_worker_error`) only with the separate audit credential via `ken publish audit`.
4. To stop managed delivery immediately during an incident or rollback, run `ken publish rollback`; future submissions through CLI, workbench, joined, and child gates immediately return `RELEASE_BLOCKED` with zero delivered bytes while every previously committed exposure, decision, and audit record stays preserved on disk.

The illustrative commands in Listing 5 run operator recovery, privileged audit inspection, and rollback using fail-loud environment variables.

```bash
PUB_CONFIG="${PUB_CONFIG:?set PUB_CONFIG to a ken.managed-publish-config/v1 JSON file}"
OP_CRED="${OP_CRED:?set OP_CRED to the operator credential file}"
AUDIT_CRED="${AUDIT_CRED:?set AUDIT_CRED to the separate audit credential file}"
AUDIT_LOG="${AUDIT_LOG:?set AUDIT_LOG to the restricted privileged audit JSONL file}"

ken publish recover --config "$PUB_CONFIG" --operator-credential-file "$OP_CRED"
ken publish audit --config "$PUB_CONFIG" --audit-credential-file "$AUDIT_CRED" --audit-log "$AUDIT_LOG"
ken publish rollback --config "$PUB_CONFIG" --operator-credential-file "$OP_CRED"
```

_Listing 5. Illustrative operator recovery, privileged audit inspection, and rollback commands. Never delete exposure ledger files during rollback._

Preserving the exposure ledger across rollback guarantees that re-enabling publication later cannot forget prior audience disclosures (`ADR 0003`).

## Offline reader boundary

An offline reader (`ken.shell-offline-reader/v1`, `ken verify`, `ken ask`, `ken compare`, or `ken reader`) may inspect and replay an already delivered carrier and display historical statements embedded in it, but has zero authority to approve a new publication, override a refusal, or spend a shared privacy budget (`RFC 12` §6). `ManagedPublicationGate` unconditionally refuses any `AdapterInterface::OfflineReader` submission with `RELEASE_BLOCKED` and records `offline_reader_authority_refused` in privileged audit storage without modifying the store.

Unmanaged copies already held by recipients are outside KEN control and have no planned enforcement; revoking future access or rolling back managed publishing stops future handoff only and cannot retract previously delivered files.

## Colophon

This reference page was updated by Composer on 2026-12-30 and is pending human review. The candidate checklist procedure is agent-written from the current library types and the observed cargo commands named above.

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| Authors | James Ross, Antigravity |
| Anchors | `crates/ken-bundle/src/publisher/gate/`, `crates/ken-bundle/src/publisher/rollout/`, `crates/ken-workbench/src/managed_publish.rs`, `crates/ken-cli/src/publish/`, `crates/ken-cli/src/publish_cmd.rs`, `crates/ken-cli/tests/ken_u13_contract.rs`, `crates/ken-bundle/tests/ken_z03_contract.rs`, `fixtures/publisher/dc08_managed_publication_cases.json`, `fixtures/publisher/z03_rollout_rehearsal_cases.json` |
| Review status | Pending human review |

_Table 8. Documentation colophon for `docs/topics/publishing/README.md`._

Keep managed publishing and all additive capability profiles disabled until trusted policy, protected storage, verified negative controls, and explicit data-owner signoff are in place for the target deployment.
