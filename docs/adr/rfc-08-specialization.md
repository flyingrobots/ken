---
title: "RFC 08 — Verified Specialization and Incremental Execution"
summary: "Covers resource bounds, columnar and AOT projections, incremental circuits, and GPU research constraints."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 08 — Verified specialization and incremental execution

Status: proposed | G7A/G8

## Resource bounds (P01)

Classify operators by required input rows/bytes, key widths, group cardinality, exact numeric bit bounds, retained values and output size. Derive conservative bounds from declared physical layout plus verified cut statistics; unknown bound means runtime-budgeted execution or refusal of static-bounded profile. Include parser, decoding, indexes, sorting, lineage, numeric allocations and host overhead. A bounded arena is not a universal no-OOM guarantee. Use isolated worker/process limits and cancellation where supported; wall time is operational, not semantic. Budget exhaustion never yields complete success.

## Columnar and AOT (P02)

JSONL is not fixed stride. Build disposable typed columnar projections with validity bitmaps, offsets for variable width and native evidence references. Bind cut/catalog/layout and verify against reference; imported accelerators untrusted until checked. Compile supported logical operators to native/WASM/SIMD; no arbitrary host functions. Preserve exact profile, canonical ordering and lineage. Unsupported operations fall back or fail explicitly. Measure end-to-end including projection construction and cut verification. Ambyte lowering is a later adapter, contingent on actual authority/resource semantics; do not create a second incompatible proof system.

## Incremental circuits (P03)

For compatible cuts and unchanged catalog/profile, compute resolved fact changes as signed removals/additions. Maintain per-grain winners and retraction evidence; corrections can remove prior Gold contributions. Use operator-specific state and inverse/merge laws; exact median/distinct may need retained multisets or rebuild. Non-ancestor cuts or policy changes use full reference rebuild unless separately supported. Incremental semantic result and lineage must equal full rebuild at target cut; physical circuit state excluded from identity.

## GPU (P04)

Research target for supported bounded columnar operators. Browser transfer, memory limits and numerical capability are measured; no blanket 60fps promise. GPU results must match applicable profile or be explicitly approximate under a separately specified profile.

Acceptance: P01 bound counterexamples and budget failures; P02 reference parity including malformed projection, nulls and numeric edges, measured cold/warm cost; P03 correction/retraction/group move and cut sequence differential rebuild; P04 benchmark with dataset, hardware, frame latency and exactness disclosure. Sidecars remain governed by v3 Q04 trust rules.
