---
title: "RFC 03 — Portable Typed Query IR and Historical Providers"
summary: "Defines the minimal logical query IR, derivation identity rules, and provider protocol for historical cut reconstruction."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 03 — Portable typed query IR and historical providers

Status: proposed | G0/G3/G4/G7B

## Logical IR (R01)

Study Substrait and existing relational representations before ratification. The minimal proposed wire model is a versioned tagged tree: Scan(relation), Filter(input,predicate), Group(input,keys,measures), Project(input,fields), Sort(input,keys), Limit(input,count). Expressions are typed Field, Literal, Compare, Boolean, IsNull, In, Like and aggregate references; no arbitrary host callbacks. Each node carries resolved field IDs and semantic type; ordering and null semantics explicit. Relation resolution (Bronze/Silver/Gold) is defined by catalog and provider, not hidden in a physical scan. Gold derives before outer predicates. Preserve v3 grammar and logical ordering. Canonical arrays preserve semantic order; do not reorder expressions merely because they look commutative. Reject unknown operators/fields. SQL and programmatic frontends lower to the same IR when structurally equivalent; no promise of deciding arbitrary query equivalence.

## Identity (R02)

Proposed `data-query-ir/v1` domain over normalized typed tree, explicit parameter values and profile references. Derivation binds query IR digest, provider cut identity, catalog digest, numerical and execution semantic profiles, authorized scope and canonical result digest. Physical plan, elapsed time, cache state and invocation ID excluded. Keep result digest and derivation digest separate to avoid circularity. Use existing v3 derivation framing where compatible; any incompatible wire change gets a new version at G0.

## Provider protocol (R03)

A provider advertises versioned capabilities, catalog compatibility, capture/resolve cut, verify cut, scan relation at cut, reconstruct lineage, and availability. Scans return typed witnessed rows and native evidence references. Cut identity is tagged by provider kind and namespace. Provider owns native reconstruction; KEN must not apply LATEST_OBSERVED to Git-Warp graph state or Echo state unless explicitly defining an analytical projection over observations. Reference Parley provider implements raw JSONL scans and v3 resolution. Optional pushdown is a capability with independent parity evidence; unsupported pushdown falls back. Authorization and cancellation propagate through every call.

## Second provider (R04)

Git-Warp first: expose nodes, edges and patch history at a native frontier, using actual runtime APIs after audit. Echo next: expose state and receipts at a native worldline cut. No causal consistency claim for arbitrary multi-provider snapshots. No cross-provider joins in v1. Stabilize the protocol only after two materially different providers pass conformance. Native evidence identity must survive roundtrip and lineage reconstruction.

Acceptance: R01 invalid IR and equivalent frontend fixtures; R02 same query different plans/receipts same identity, changed cut/profile differs; R03 unavailable history, denied scope, cancellation, scan order permutation; R04 native state comparison and native evidence roundtrip for each provider. Do not claim graph traversal support until recursive operators are specified.
