---
title: "KEN Connected Trusted Reader — Local Provider Configuration"
summary: "Opt-in local Parley-vous provider configuration and CLI usage for the separately launched trusted reader, isolated from the offline HTML distribution."
type: reference
created: 2026-12-30T00:00:00-08:00
updated: 2026-12-30T00:00:00-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Connected trusted reader and local provider configuration

The separately launched `ken reader` command imports checked `.ken` or `.html` investigation carriers strictly as data and optionally compares them against one locally configured and locally authorized Parley-vous store (`RFC 13` §5, `PR08`, `T13`). Local provider configuration is owned solely by the recipient's trusted environment and is never embedded in or read from an offline distribution.

## Separation from the offline HTML distribution

Offline investigation carriers (`ken.shell-offline-reader/v1` in `crates/ken-bundle/src/html/reader.rs`) retain a fixed Content Security Policy with `default-src 'none'` and `connect-src 'none'`. Opening an HTML carrier in `ken reader` uses the `T06` data-only byte extractor (`decode_html_carrier_v2`) and never executes embedded viewer scripts, embedded WebAssembly modules, or embedded endpoint hints.

| Surface | Network and source authority | Mutation policy |
| --- | --- | --- |
| Offline HTML reader (`ken.shell-offline-reader/v1`) | Fixed `default-src 'none'; connect-src 'none'`; zero live source access and zero embedded credentials | Read-only offline replay over embedded carrier bytes |
| Offline native verifier (`ken verify`) | Strictly offline; zero live source access and zero viewer script or WASM execution | Read-only verification under recipient `ken.verify-policy/v1` |
| Connected trusted reader (`ken reader`) | Opt-in local Parley-vous access via `--provider-config`; ignores any endpoints embedded in the imported carrier | Strictly read-only on original carrier and source; `--export-fresh` refuses to overwrite `--carrier` or any configured input file (`--policy`, `--provider-config`, or configured source files) |

_Table 1. Authority and mutation boundaries separating the offline distribution, native verifier, and connected trusted reader. Connected source access is never enabled by an imported carrier._

Because local provider configuration lives outside the portable artifact, revoking local authority or dropping `--provider-config` leaves the original `.ken` or `.html` carrier verifiable offline with an unchanged `artifactDigest`.

## Local provider configuration schema (`ken.local-provider-config/v1`)

Local provider configuration files use strict JSON decoding (`deny_unknown_fields`, no duplicate keys, no NUL bytes) parsed by `ken_cli::reader::parse_local_provider_config_json` in [config.rs](../../../crates/ken-cli/src/reader/config.rs). Automatic discovery and non-Parley-vous provider kinds are rejected.

| Field | Type | Requirement and handling |
| --- | --- | --- |
| `version` | String | Must equal `"ken.local-provider-config/v1"`. |
| `providerId` | String | Non-empty private local identifier; never disclosed on denial or exported in fresh carriers. |
| `providerKind` | String | Must equal `"parley-vous"`; all other provider kinds and automatic discovery are refused. |
| `rootPath` | String | Local directory root of the Parley-vous store; private coordinate never exported or disclosed on denial; symlinks rejected. |
| `namespace` | String | Logical namespace served by the local Parley-vous store; must match the pinned investigation namespace. |
| `files` | Array | Non-empty explicit list of `{ "logicalName", "source" }` (`"history"` or `"receipt"`) entries with safe relative POSIX paths and zero duplicates. |
| `authority` | Object | Local grants (`principal`, `grantedNamespaces`, `grantedRelations`, `grantedScopes`, `allowFreshCutRead`, optional `credential` and `expectedCredential`) checked before any provider read. |

_Table 2. Required fields of `ken.local-provider-config/v1`. Every private coordinate and credential stays local to the reader process and is excluded from reports and exported carriers._

The illustrative configuration in Listing 1 shows a local Parley-vous provider file with explicit history segments and local authority grants.

```json
{
  "version": "ken.local-provider-config/v1",
  "providerId": "local-parley-primary",
  "providerKind": "parley-vous",
  "rootPath": "/path/to/local/parley-store",
  "namespace": "pr08-ranked-live",
  "files": [
    { "logicalName": "history/01_base.jsonl", "source": "history" },
    { "logicalName": "history/02_corrections.jsonl", "source": "history" }
  ],
  "authority": {
    "principal": "analyst@example.internal",
    "grantedNamespaces": ["pr08-ranked-live"],
    "grantedRelations": ["items"],
    "grantedScopes": ["scope:pr08:ranked-complete"],
    "allowFreshCutRead": true,
    "credential": "replace-with-local-token",
    "expectedCredential": "replace-with-local-token"
  }
}
```

_Listing 1. Illustrative `ken.local-provider-config/v1` configuration file. Replace placeholder paths and tokens locally; never commit real credentials or include this file in portable distributions._

Credentials are wrapped in `SecretCredential` with redacted `Debug` formatting and omitted from `Serialize`, preventing accidental leakage into logs, canonical JSON reports, session transcripts, or exported `.ken` carriers.

## Source comparison statuses and CLI usage

Running `ken reader` verifies the imported carrier offline first (`UncheckedCarrierRefused` on failure, with zero provider reads), authorizes local access before touching the Parley-vous adapter, verifies the pinned cut prefix before inspecting appended events, and emits a canonical `ken.connected-read-report/v1` document on stdout.

| `sourceStatus` | Meaning | Separate fresh investigation | Exit code |
| --- | --- | --- | --- |
| `offline_only` | `--provider-config` was omitted; offline verification ran with zero live source reads | None | `0` when offline verification passes |
| `matched` | Local authorized source matched the pinned cut prefix and manifest digest exactly | None | `0` |
| `advanced` | Local authorized source verified the pinned prefix intact and carried appended events or new files | Populated with distinct `cutId` and `artifactDigest`; original `artifactDigest` unchanged | `0` |
| `denied` | Initial local-authorization check refused access (executing zero provider reads), or fresh-cut admission was refused under current trust policy after source inspection (for example, missing `localReconstructor`); zero private source coordinates disclosed in either case | None | `1` |
| `disconnected` | Configured local source root was unreachable or unavailable | None | `1` |
| `diverged` | Live source contradicted the pinned prefix (missing, truncated, tampered, namespace mismatch, or conflicting `(run, seq)` record) | None | `1` |

_Table 3. Distinct `sourceStatus` outcomes reported by `ken reader`. Only a verified source advance mints a separate fresh-cut investigation._

The illustrative command in Listing 2 opens an offline HTML carrier, compares it against a locally configured Parley-vous store, and exports a separate `.ken` carrier if the source has advanced.

```bash
CARRIER_PATH="${CARRIER_PATH:?set CARRIER_PATH to a .ken or .html carrier}"
POLICY_PATH="${POLICY_PATH:?set POLICY_PATH to a ken.verify-policy/v1 JSON file}"
PROVIDER_CONFIG="${PROVIDER_CONFIG:?set PROVIDER_CONFIG to a ken.local-provider-config/v1 JSON file}"
FRESH_OUT="${FRESH_OUT:?set FRESH_OUT to a separate output .ken path}"

ken reader \
  --carrier "$CARRIER_PATH" \
  --policy "$POLICY_PATH" \
  --provider-config "$PROVIDER_CONFIG" \
  --format auto \
  --export-fresh "$FRESH_OUT"
```

_Listing 2. Illustrative `ken reader` invocation comparing an imported carrier against a locally authorized Parley-vous store. Omit `--provider-config` to reopen the carrier strictly offline._

End-to-end contract coverage and synthetic fixtures live in [pr08_connected_reader.json](../../../fixtures/replay/pr08_connected_reader.json) and [ken_t13_contract.rs](../../../crates/ken-cli/tests/ken_t13_contract.rs).

## Colophon

This reference page was written by Antigravity on 2026-12-30 and is pending human review.

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| Authors | James Ross, Antigravity |
| Anchors | `crates/ken-cli/src/reader/`, `crates/ken-cli/src/reader_cmd.rs`, `crates/ken-cli/tests/ken_t13_contract.rs`, `fixtures/replay/pr08_connected_reader.json` |
| Review status | Pending human review |

_Table 4. Documentation colophon for `docs/topics/connected-reader/README.md`._

Keep local provider configuration outside portable `.ken` and `.html` artifacts so offline distributions remain self-contained and credential-free.
