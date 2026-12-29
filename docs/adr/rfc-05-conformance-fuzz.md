---
title: "RFC 05 — Wesley Fuzz and Independent Conformance"
summary: "Defines seeded fixture generation, metamorphic and differential checking, and shrinking requirements for KEN."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 05 — Wesley Fuzz and independent conformance

Status: proposed | G1 onward

Generated tests exercise declared contracts; independent tests examine the compiler and executor themselves. A generated expected result from the implementation under test is not an oracle.

## Generator (F01)

Proposed `wesley fuzz` consumes a versioned catalog and seed, emits bounded ledger/query fixtures with generator version, seed, schema identities and expected obligation class. Generate valid and deliberately invalid cases separately: ties, late arrivals, duplicate identity, conflicting identity, partial tail, corrections, tombstones, retractions, unsafe integers, nulls, unknown schema versions and illegal measures. No random host time or unrecorded seed. Keep raw invalid bytes where parsing is under test. No production data required.

## Metamorphic and differential checks (F02)

Permute admissible input order, relocate cuts, append after frozen cut, remove indexes, vary plan and invocation identity. Compare semantic bytes, not metrics. Compare SQL shared subset against normalized SQLite/DuckDB per v3; exact arithmetic outside oracle range uses independent arbitrary-precision fixtures. Independently enumerate contributors and resolution evidence. A skipped oracle case is not a pass. Invalid input must produce typed failure rather than partial success.

## Shrinking and evidence (F03)

Shrink records, fields and query tree while preserving failure predicate and required validity class. Retain original seed and minimized fixture, both cut manifests, catalog, query, expected and actual result, first difference, tool versions. Bound generation and shrinking time. Private exam cases are authored separately and withheld from implementation agents until candidate freeze. Axio integration optional; never allow candidate to rewrite expected outputs.

Acceptance: F01 reproducible seeds and valid/invalid classification; F02 seeded faulty executor mutations detected (wrong winner, dropped offset, null count, unsafe sum); F03 minimized failure reproduces independently and candidate digest is bound. Run small deterministic corpus in PR CI, larger seeded campaigns separately; report actual counts and failures.
