---
title: "RFC 07 — Structured Fact Court and Conservation Laws"
summary: "Defines structured metric claim validation and exact conservation-law verification across historical transitions."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 07 — Structured Fact Court and conservation laws

Status: proposed | G4/G5, native worldlines G7B

## Structured claims (C01)

A metric assertion carries subject, measure identity, typed value, unit, reporting interval, cut, catalog/profile, derivation digest and output selector. Validator resolves a complete derivation, checks authorization, exact value/type/window/subject match and independently verifies or uses an explicitly trusted verification receipt. A hash alone is not verification. Unknown or unavailable evidence is rejected or labeled unverified, never accepted as fact. Desk may enforce this for designated structured claim messages; free-form discussion remains distinct. Generated prose must preserve the structured claim; arbitrary natural language is not mechanically proven.

## Conservation (C02)

Declare conserved quantity, population boundary, initial state, source/sink event types, unit and transition identity. For each complete transition verify after = before + authorized sources - authorized sinks. Internal transfers cancel only when both sides are within scope and represented. Use Bunny exact arithmetic; missing events or incomplete population yield INSUFFICIENT_EVIDENCE, not pass. Verify every transition in canonical native order; report first violation with before/after state and source/sink evidence. Historical verification is separate from runtime enforcement. No claim of exploit prevention solely from analytics.

Acceptance: C01 downloads mislabeled users rejected, changed window/value, unavailable derivation, unauthorized scope, valid claim accepted; C02 balanced transfer, mint/burn, duplicate creation, missing counterpart, incomplete history, first violation. Echo integration must compare native tick receipts, not infer causal order from timestamps.
