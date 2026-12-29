---
title: "KEN — Engineering Canon"
summary: "Navigation spine and reading order for all durable KEN architecture decisions, verification ledgers, and delivery plans."
type: reference
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:27:00-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# KEN — engineering canon, proposed edition 4

**Every number has a story. Now you can prove it.**

KEN defines analytical law; Wesley compiles it; Bunny defines numerical law; Parley-vous owns recorded history; Parley-SQL is the first reference execution target. Git-Warp and Echo retain their native history semantics. Axio evaluates evidence, not marketing claims.

This bundle is an additive normative amendment to the historical v3 baseline, not a claim of implementation. Read [RFC 00 — Integration](adr/rfc-00-integration.md) first: it resolves precedence and identifies decisions still requiring ratification. ADRs in `docs/adr/` are proposed accepting decisions, effective only on maintainer ratification. Numbers are local bundle identifiers, not repository RFC numbers.

## Reading order

Start with integration rules in Table 1 before moving to domain-specific RFCs, verification ledgers, and delivery plans.

| Path | Category | Purpose |
| --- | --- | --- |
| [adr/0000-g0-audit.md](adr/0000-g0-audit.md) | Decision (accepted) | Ecosystem API audit and ratified G0 decisions |
| [adr/rfc-00-integration.md](adr/rfc-00-integration.md) | Decision (draft) | Authority, compatibility, and canonical identity |
| [adr/rfc-01-semantic-types.md](adr/rfc-01-semantic-types.md) | Decision (draft) | Semantic types and lawful analytics |
| [adr/rfc-02-numeric-profiles.md](adr/rfc-02-numeric-profiles.md) | Decision (draft) | Bunny numerical profiles |
| [adr/rfc-03-query-ir-providers.md](adr/rfc-03-query-ir-providers.md) | Decision (draft) | Portable query IR and history providers |
| [adr/rfc-04-explain-delta.md](adr/rfc-04-explain-delta.md) | Decision (draft) | Explain changed conclusions |
| [adr/rfc-05-conformance-fuzz.md](adr/rfc-05-conformance-fuzz.md) | Decision (draft) | Independent examinations and generated adversarial tests |
| [adr/rfc-06-workbench-publication.md](adr/rfc-06-workbench-publication.md) | Decision (draft) | Interactive and portable investigations |
| [adr/rfc-07-claims-conservation.md](adr/rfc-07-claims-conservation.md) | Decision (draft) | Fact Court and historical conservation laws |
| [adr/rfc-08-specialization.md](adr/rfc-08-specialization.md) | Decision (draft) | Bounded execution, incremental, and accelerated backends |
| [adr/rfc-09-rehearsal-research.md](adr/rfc-09-rehearsal-research.md) | Decision (draft) | BLADE, worldlines, and proof research |
| [topics/delivery/README.md](topics/delivery/README.md) | Topic index | Delivery planning and task graph overview |
| [topics/delivery/build-plan.md](topics/delivery/build-plan.md) | Reference | Gate DAG and implementation tickets |
| [tasks.json](tasks.json) | Data | Portable proposed task DAG, not a Taskalisk import schema |
| [topics/verification/README.md](topics/verification/README.md) | Topic index | Verification ledger and gate receipts overview |
| [topics/verification/test-plan.md](topics/verification/test-plan.md) | Reference | Independent exam and evidence protocol (`E01`–`E32`) |
| [topics/verification/g5-reconciliation.md](topics/verification/g5-reconciliation.md) | Report | Frozen-cut reconciliation report for `gh-profile` |
| [topics/verification/g6-exam-receipt.md](topics/verification/g6-exam-receipt.md) | Report | G6 release exam receipt (`W01`–`W02`, `Q10`, `E21`–`E24`) |

_Table 1. Complete KEN documentation index and reading order. Every durable document in `docs/` is linked here using `kebab-case.md` filenames relative to `docs/README.md`._

Do not treat historical roadmap dates or example values as verified measurements. No capability is unlocked by these documents alone. Note: the historical `baseline-v3/` directory is not included in this repository checkout.

## Colophon

These pages were reorganized and formatted by Antigravity on 2026-12-29 against `DOCUMENTATION_STANDARDS.md` and `MARKDOWN.md`. All editorial, normative, and target-reader checks remain **human review pending**.

| Field | Value |
| --- | --- |
| Date | 2026-12-29 |
| Authors | James Ross, Antigravity |
| Layout check | `kebab-case.md` under `docs/adr/` and `docs/topics/` (`README.md` index only) |
| Formatting check | `wide-md --check README.md docs/**/*.md` |
| Review status | Human review pending |

_Table 2. Documentation colophon for `docs/README.md`. Pages in this tree are agent-assisted and require maintainer review before ratification._

All durable documentation pages remain under active curation until human review signs off.
