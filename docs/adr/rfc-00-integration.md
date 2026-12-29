---
title: "RFC 00 — Integration and Normative Precedence"
summary: "Defines authority boundaries, v3/v4 compatibility amendments, canonical JCS framing, and trust boundaries for KEN."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 00 — Integration and normative precedence

Status: proposed | Gate G0

The v3 ledger-cut, KEN and Parley-SQL RFCs remain normative except where an explicit amendment below supersedes them. New features are opt-in by versioned semantic profile; a v3 catalog must not be silently interpreted as v4. All MUST statements in the new RFCs are covered by their named acceptance families. Unsupported capabilities fail closed.

## Authority and compatibility (I01)

Wesley owns structural lowering; KEN owns semantic catalog and relational laws; Bunny owns reusable numeric laws; providers own native cut identity and reconstruction; executors own physical plans; Axio may judge acceptance independently. None requires a specific implementation language. No backend may substitute its own resolution or arithmetic policy. Parley-SQL remains a TypeScript reference target unless a later ADR changes it. Rust is the default for new shared native components; TypeScript for UI. Audit actual APIs before creating crates or packages.

## Explicit amendments (I02)

* Replace unqualified v3 aggregate permission with semantic typing in RFC 01. Existing structural validity is necessary, not sufficient.
* Replace locally defined arithmetic implementation requirements with the numerical profile in RFC 02; preserve v3 exact results for the shared subset.
* Query identity binds the typed logical IR in RFC 03, not source formatting or a physical plan. Source text is optional provenance.
* Keep ledger cut independent of catalog. Do not call a timestamp filter a cut. Keep invocation IDs outside semantic hashes.
* Catalog extension fields are versioned and included in semantic identity. Use `wesley-data-catalog/v2` for the extended format; retain v1 for old catalogs. Reject unknown semantic fields. Do not relabel old digests.
* Existing v3 test IDs D/L/Q and G01–G06 remain required. New tests supplement them. The original roadmap is historical; [build-plan.md](../topics/delivery/build-plan.md) is the proposed replacement dependency order.

## Canonical framing (I03)

Use v3 Gate Zero JCS rules (RFC 8785), including rejection of duplicate keys, invalid Unicode and unsafe untagged integers. Domain framing is `SHA256(UTF8(domain) || 0x00 || JCS(payload))`. JSON object keys sort by RFC 8785 §3.2.3 UTF-16 code-unit order; unordered named arrays sort by UTF-8 name, ordered tuples retain order. Exact values are tagged integer/rational objects as in v3. Catalog v2 contains format, semanticProfile, numericProfiles, relations; relation extensions contain grain, field semantic types, aggregation laws and temporal roles. No implicit defaults in hashed objects. Metadata lives outside. Ratified at G0 (2026-12-25): reuse `wesley-cli-canon` / `axio-core` RFC 8785 JCS + `0x00`-framed SHA-256 convention.

## Trust boundary (I04)

A digest commits to bytes; a derivation commits to inputs and outputs; independent replay checks computation; authenticated completeness proofs are separate. None proves source testimony truthful. A missing historical prefix, unavailable profile or unsupported operator yields a typed failure, not a substitute result. Authorization is checked at each access and is not granted by a digest.

Acceptance: I01 ownership/unsupported target fixtures; I02 old/new profile rejection and migration fixtures; I03 independent canonical vectors including nonempty catalogs; I04 tampered and unavailable artifact fixtures. Gate G0 requires explicit schema encoding and profile ratification before production wire formats freeze.
