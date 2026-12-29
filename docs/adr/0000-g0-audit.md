---
title: "G0 — Ecosystem API Audit & Ratification Record"
summary: "Ratified G0 record auditing ecosystem repository APIs and recording schema, JCS, numeric, directive, and IR decisions."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: accepted
authors:
  - James Ross
  - Antigravity
---

# G0 — Ecosystem API Audit & Ratification Record

Status: **ratified 2026-12-25** (G0a, G0b, G0c). Audited against local HEADs on 2026-12-25.

## Audited Repositories

Table 1 summarizes the local HEADs inspected during G0 and the specific gaps relative to KEN's proposed RFCs.

| Repo | HEAD | Relevant Modules / Findings | Gap vs. KEN RFCs |
| --- | --- | --- | --- |
| `wesley` | `4a9b8a91` | `wesley-cli-canon` implements RFC 8785 JCS (`canonicalize_value_jcs`, UTF-16 code-unit key sort, rejects nonfinite numbers & NULs) and `SHA256(UTF8(domain) \|\| 0x00 \|\| canonical_bytes)`. `wesley-core` has `semantic_profile` and `domain_digest`. `wesley-ir` has `ir.rs`, `semantic_ir.rs`, `version.rs`. | Schema digest encoding still needs ratification; `wesley-data-catalog/v2` and `@measure`/`@temporal` directives are not yet implemented. |
| `wesley-parley-vous` | `64beabd` (`v0.1.0-alpha.2`) | Generates typed Parley-vous emit/read bindings and schemas from GraphQL SDL (`@parley_vous_*`). | Does not emit KEN semantic catalog metadata. |
| `parley-vous` | `f8fa544c` | `parley-vous-core` provides `no_std` SHA-256 (`digest.rs`), `format.rs`, `number.rs`, `read/`, `write/`, `location/`, `schema/`, `messages/`. | Committed cut manifest (`L01`–`L06`) needs audit against `location/` and `read/` APIs in G2B. |
| `bunny` | `118744a` | `bunny-num` is `#![no_std]` fixed-point (`fixed_q32_32`, `fixed_angle`, `fixed_divisor`, `u32_div_round_even`). | Does **not** yet provide arbitrary-precision signed integers, reduced rationals (`bunny.exact/v1`), or binary64 profile helpers (`N01`–`N02`). |
| `gh-profile` | `27850fb` | `schema/gh-profile.graphql` uses `@table`, `@primaryKey`, `@index`, `@default`, `@parley_vous_*`, `@cliTool`, `@cliCommand`, `@cliResult`, `@pos`, `@flag`. | First overlay target (`G2C`); will add `@measure` / `@temporal` once Wesley directive syntax is ratified. |
| `axio` | `4a25629` | `axio-core` (`#![forbid(unsafe_code)]`) already has strict JSON parsing (`parse_strict_json_value`), RFC 8785 JCS (`encode_canonical_jcs`, `cmp_utf16`, `JCS_MAX_SAFE_INT`/`JCS_MIN_SAFE_INT`), `ObligationRegistry`, `verify_receipt`, `explain_receipt`, `diff_policy`, and in-toto Statement v1 envelopes. | Ready to integrate as an independent verifier once KEN receipt schemas are frozen. |

_Table 1. Ecosystem repository audit against KEN RFCs as of 2026-12-25. Reusable JCS and digest conventions already exist in `wesley-cli-canon` and `axio-core`, while semantic directives and exact numeric profiles require follow-on work._

These findings anchor the ratified G0 decisions below without introducing sibling path dependencies into KEN.

## JCS Subtlety Found

- `wesley-cli-canon` and `axio-core` both sort **JSON object keys** by **RFC 8785 §3.2.3 UTF-16 code-unit order**.
- [rfc-00-integration.md](rfc-00-integration.md) says *"Unordered named collections sort by UTF-8 name"*. Clarify in ratification that UTF-8 name sort applies only to **arrays of named entries**, while JCS object keys always use RFC 8785 UTF-16 code-unit order.

## Ratified Decisions (2026-12-25)

1. **Schema digest encoding (I03):** Reuse the `wesley-cli-canon` / `axio-core` framing `SHA256(UTF8(domain) || 0x00 || JCS(payload))`.
2. **JCS ordering wording (I03):** RFC 8785 §3.2.3 UTF-16 code-unit sort for JSON object keys; UTF-8 name sort only for unordered named arrays.
3. **`bunny.exact/v1` home (N01 / G2A):** Bunny owns numerical semantics (`flyingrobots/bunny#522`); `flyingrobots/bunny#521` (published in `bunny-num` `0.8.0`) delivers finite `binary64` literal conversion. KEN wires `ken-numeric` against published `bunny-num` from crates.io (no sibling path/git deps).
4. **Directive syntax (S01 / G2C):** `@measure(kind:, unit:, additiveAcross:, law:)` and `@temporal(role:)` (no collisions with `gh-profile` / Wesley / Parley-vous directives).
5. **Logical IR target (R01 / G3):** Minimal tagged tree (`Scan`, `Filter`, `Group`, `Project`, `Sort`, `Limit`) for `data-query-ir/v1`; Substrait adapter deferred post-G6.
6. **`baseline-v3/` pointer:** Removed from [docs/README.md](../README.md) with explicit note that historical `baseline-v3/` is not included in this checkout.

## Next Gate

G0 is closed. Proceeding to **G1: Implement canonical primitives and independent vectors (`G01`–`G06`, `I03`)** in `crates/ken-canon` (`#![forbid(unsafe_code)]`) with zero sibling repo dependencies.
