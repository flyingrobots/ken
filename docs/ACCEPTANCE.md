---
title: "Independent Acceptance Examination"
summary: "Evidence protocol and concrete independent acceptance probes (E01–E32) for verifying KEN implementations."
type: reference
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Independent acceptance examination

Status: proposed. The following are test designs, not executed results.

## Evidence protocol

Freeze candidate commit/artifact digest, catalog/profile versions, cut and test corpus digest before examination. Independent examiner owns expected results and negative controls. Record command, environment, exit status, canonical actual/expected bytes, first difference, and evidence references. A skipped test is not a pass. READY requires every applicable named family in the baseline and amendments; unsupported capabilities must be refused. Axio may consume these receipts once its actual integration API is audited. No fabricated READY receipt.

## Concrete independent probes

Table 1 lists the thirty-two concrete probe designs that an independent examiner runs against a frozen candidate.

| Probe | Input | Expected |
|---|---|---|
| E01 | Same fact 1200 then 900; WHERE >1000 | No Silver row |
| E02 | Retract 900 correction | 1200 restored |
| E03 | Winning tombstone | No row; resolution evidence retained |
| E04 | Retract winning tombstone | Prior eligible assertion restored |
| E05 | Conflicting same run/seq | Integrity error |
| E06 | Append backdated observation after cut | Old derivation unchanged |
| E07 | Relocate verified cut | Same cut identity |
| E08 | Sidecar omits matching offset | Strict verification detects or ignores index |
| E09 | Sum daily unique visitors | E042 before history I/O |
| E10 | Compare bytes and milliseconds | Type rejection |
| E11 | Compare event time and observation time | Type rejection absent explicit supported conversion |
| E12 | Cohorts 1/2 and 9/10 | Combined ratio 5/6 |
| E13 | SUM 9007199254740993 + 2 | Exact 9007199254740995 |
| E14 | AVG integers 1 and 2 | Rational 3/2 |
| E15 | Different invocation IDs, same semantic inputs | Same derivation identity |
| E16 | Reordered admissible input | Same canonical result and lineage |
| E17 | Correction crosses WHERE boundary | Exact delta debit/credit |
| E18 | Group changes after correction | Debit old group, credit new group |
| E19 | Same value, different winning evidence | Zero numeric delta, changed evidence |
| E20 | Median changes | Before/after and contributor changes; no fabricated unique attribution |
| E21 | Budget exhausted mid-query | Typed failure, no complete result |
| E22 | Workbench output exceeds preview cap | Explicit incomplete preview |
| E23 | Unauthorized lineage/export | Refusal |
| E24 | Tampered portable bundle | Integrity error |
| E25 | Downloads claim labeled unique users | Structured claim rejection |
| E26 | Transfer within complete population | Conservation passes |
| E27 | Duplicate creation without authorized source | First violating transition reported |
| E28 | Missing counterpart/partial population | Insufficient evidence |
| E29 | Incremental retraction restores old winner | Same semantic bytes as full rebuild |
| E30 | BLADE authorized metric change | Accept only if declared compatibility obligations pass |
| E31 | Counterfactual assertion | Never labeled actual observation |
| E32 | Missing qualifying record in proof research fixture | Completeness claim must fail |

_Table 1. Concrete independent acceptance probes (E01–E32). Each row specifies a test input and required outcome across history resolution, semantic typing, exact arithmetic, deltas, bundles, and conservation._

These probes supplement, not replace, baseline D/L/Q/G and new I/S/N/R/X/F/W/C/P/B families. Add independently authored randomized cases and fault-injected negative controls. The generator cannot supply its own sole oracle. Exact result comparisons include semantic types and lineage, not just displayed numbers.

## Release evidence

G1 cross-language golden bytes; G3 diagnostics before reads; G4 reference semantics and replay; G5 real frozen-cut parity report; G6 authorized workbench and portable replay; later gates measured performance or native provider parity. Research exits are not production certification. Keep evidence available or report unavailable on replay.
