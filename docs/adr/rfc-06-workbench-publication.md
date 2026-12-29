---
title: "RFC 06 — Workbench and Executable Publications"
summary: "Specifies the SQL workbench tab, portable investigation bundles, and executable publication targets."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 06 — Workbench and executable publications

Status: proposed | G6, offline acceleration G7A

## Workbench (W01)

Add SQL tab to gh-profile stream explorer, with catalog autocomplete, active committed cut, semantic diagnostics, result preview, typed IR, lineage inspector and EXPLAIN DELTA. Query execution is authorized, cancellable and budgeted. Display cut/catalog/profile identities, preview truncation and unavailable history. No OFFSET in v1. A preview is not a complete derivation. Reauthorize lineage and exports. Never expose private evidence merely because a result is visible.

## Portable investigation (W02)

Bundle manifest contains version, required cut bytes or explicitly external content references, catalog, typed query, profiles, expected result and lineage commitments, optional receipts. Verify identities before execution; missing dependency is explicit. Import uses bounded extraction, rejects unsafe paths and duplicate entries, does not execute arbitrary embedded code. Offline claim requires all dependencies locally available. Redaction creates a new dataset/cut and requires recomputation; do not claim identical original derivation after removing evidence.

## Executable publishing (W03)

Proposed `wesley-publish` target resolves declared metric/chart references in Markdown against complete derivations. Bind units, reporting window, labels and query identity. Fail build on missing or mismatched references. Reader can inspect or replay where authorized data is available. Arbitrary prose truth is not established by a verified chart. Browser execution uses a trusted compatible engine; embedded WASM is optional and must not acquire ambient authority.

Acceptance: W01 compile error before scan, cancellation, preview cap, unauthorized lineage; W02 relocated offline replay, missing/tampered content, unsafe archive refusal; W03 altered chart/metric fails, correct reference reproduces, prose not represented as mechanically verified. First release requires W01 and basic W02; publishing may ship separately.
