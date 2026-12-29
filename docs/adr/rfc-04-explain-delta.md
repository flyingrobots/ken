---
title: "RFC 04 — EXPLAIN DELTA"
summary: "Specifies the contract, reconciliation algorithm, and nonlinear measure handling for comparing derivations across two cuts."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 04 — EXPLAIN DELTA

Status: proposed | G5/G6

## Contract (X01)

Compare two complete derivations of the same typed query, catalog, profile and authorized scope at two cuts. Refuse incompatible inputs in v1. Later policy comparisons use a separate explicit mode. Proposed CLI `data explain-delta --from CUT_A --to CUT_B --query QUERY`; SQL sugar deferred. Neither cut is mutated. Return before/after values, result identities, per-grain transitions and evidence. Missing or unavailable evidence fails closed. A preview is explicitly incomplete.

## Algorithm (X02)

Resolve both cuts independently using reference semantics. Match Silver rows by canonical grain; classify absent->present, present->absent, changed winner/value, unchanged value with changed resolution evidence. Retain both winning refs and resolution evidence. Evaluate WHERE on each resolved side, then group and aggregate. For additive exact SUM/COUNT, emit signed contributions (remove old, add new); if a row moves groups, debit old group and credit new. Reconcile sum of contributions to exact after-minus-before. NULL/empty transitions are distinct from zero and require explicit state tags. Retractions can restore an earlier winner. Do not label every change as a new arrival.

## Nonlinear measures (X03)

For AVG report changed numerator and denominator and recompute both final values; no unique per-row causal allocation promised. For MEDIAN/MIN/MAX report changed contributors and before/after order statistics. For ranking/LIMIT report membership and ordering changes; compare underlying complete relation only if authorized and budgeted. Unsupported decomposition returns `DECOMPOSITION_UNSUPPORTED` with valid before/after derivations, not invented attribution. No claim of real-world causality.

## Acceptance

X01 same cut zero delta, mismatched catalog/profile/scope refused; X02 late correction, tombstone, retraction restoration, group move, WHERE crossing, unchanged value/new evidence, exact reconciliation; X03 median/ratio counterexample and rank boundary, unavailable history and budget failure. Independently recompute both sides; bind explanation identity to both derivations and explanation algorithm version. Workbench links every transition to native evidence.
