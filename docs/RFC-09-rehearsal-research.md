---
title: "RFC 09 — Rehearsal, Counterfactuals and Proof Research"
summary: "Specifies BLADE contract rehearsal, counterfactual worldline branching, completeness proof research, and HOLMES investigations."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 09 — Rehearsal, counterfactuals and proof research

Status: proposed | G8 / independent research

## BLADE analytical rehearsal (B01)

Freeze baseline and candidate contracts, evidence cut, numerical profile and compatibility policy. Rebuild both against equivalent input evidence; separately rehearse migration under representative traffic where relevant. Compare declared metrics with exact equality, allowed change or explicit tolerance according to policy. EXPLAIN DELTA v1 compares same contracts; cross-contract comparison requires explicit mapping and separate explanation version. Fail on unexplained changes, unavailable evidence or failed obligations. Certificate binds artifacts, environment, workload, assumptions and independent verdict. A shadow pass does not prove unconditional production safety.

## Counterfactual histories (B02)

Branch from a native cut, preserve original evidence, record hypothetical assertions/policy changes with explicit scenario identity. Never present counterfactual observations as actual testimony. Compare only compatible units/grains and explicitly identify changed assumptions. Native Git-Warp/Echo providers own branch/frontier semantics. No automatic causal inference from differences.

## Proof research (B03)

Investigate existing verifiable computation and authenticated query systems before selecting cryptographic primitives. A proof statement must bind dataset commitment, completeness scope, query/catalog/profile, resolution rules, output and authorization/disclosure policy. Membership proofs alone cannot establish completeness. Zero knowledge additionally requires a defined leakage model and public inputs. Proofs do not establish truthfulness or completeness of real-world collection. No production security claims until threat model, independent cryptographic review and adversarial tests are complete.

## HOLMES (B04)

Agent investigations record hypotheses, queries, complete derivations, competing explanations and uncertainty. Structured claims use RFC 07. An agent cannot promote correlation to causation without separately justified evidence. Bound authority, query budgets and disclosure; retain reproducible investigation bundles. Human or independent policy decides acceptance.

Acceptance: B01 intended vs unintended metric change, failed rehearsal, mismatched cut; B02 branch isolation and scenario labeling; B03 research exit requires documented proof statement, threat model and negative completeness cases, not merely a working demo; B04 unsupported claim refusal and independent investigation replay. None blocks G6.
