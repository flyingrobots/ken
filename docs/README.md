---
title: "KEN — Engineering Canon"
summary: "Index and reading order for the KEN engineering canon RFCs, build plan, and acceptance protocol."
type: reference
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# KEN — engineering canon, proposed edition 4

**Every number has a story. Now you can prove it.**

KEN defines analytical law; Wesley compiles it; Bunny defines numerical law; Parley-vous owns recorded history; Parley-SQL is the first reference execution target. Git-Warp and Echo retain their native history semantics. Axio evaluates evidence, not marketing claims.

This bundle is an additive normative amendment to the included v3 baseline, not a claim of implementation. Read `RFC-00-integration.md` first: it resolves precedence and identifies decisions still requiring ratification. ADRs are proposed accepting decisions, effective only on maintainer ratification. Numbers are local bundle identifiers, not repository RFC numbers.

## Reading order

Read the canon documents in Table 1 order, starting with integration rules before domain-specific RFCs and execution plans.

| File | Purpose |
|---|---|
| RFC-00-integration.md | Authority, compatibility and identity |
| RFC-01-semantic-types.md | Lawful analytics |
| RFC-02-numeric-profiles.md | Bunny integration |
| RFC-03-query-ir-providers.md | Portable query compiler and history adapters |
| RFC-04-explain-delta.md | Explain changed conclusions |
| RFC-05-conformance-fuzz.md | Independent examinations and generated adversarial tests |
| RFC-06-workbench-publication.md | Interactive and portable investigations |
| RFC-07-claims-conservation.md | Fact Court and historical invariants |
| RFC-08-specialization.md | Bounded execution, incremental and accelerated backends |
| RFC-09-rehearsal-research.md | BLADE, worldlines and proof research |
| BUILD-PLAN.md | Gate DAG and implementation tickets |
| ACCEPTANCE.md | Independent exam and evidence protocol |
| tasks.json | Portable proposed task DAG, not a Taskalisk import schema |

_Table 1. Engineering canon bundle reading order. Local identifiers organize the RFC bundle, build plan, and acceptance protocol without claiming repository-wide implementation status._

Do not treat historical roadmap dates or example values as verified measurements. No capability is unlocked by these documents alone. Note: the historical `baseline-v3/` directory is not included in this repository checkout.
