---
title: "ADR 0002 — Keep structural metadata separate from observed relationships"
summary: "Pin a strict companion to catalog v2 and gate joins on new IR and execution profiles."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: accepted
authors: [OpenAI Codex]
---

# ADR 0002 — Keep structural metadata separate from observed relationships

**Ratified by James Ross on 2026-12-29.** [RFC 11](rfc-11-wesley-joins.md) adds a profile alongside G0, S01 and R01.

## Context

Wesley can preserve key order, field types, annotations and nullability. A declaration cannot demonstrate the coverage or multiplicity of a particular snapshot. KEN's catalog decoder rejects unknown members. Its v1 IR and SQL grammar have one input per operator.

## Decision

Use a KEN-owned `ken.evidence-catalog/v1` companion bound to an unchanged `wesley-data-catalog/v2` base. Pin both digests as one contract for protected work. Wesley tests the structural transport and KEN owns vocabulary, normalization and interpretation. Publishers independently authorize linkage.

Keep joins out of v1. Introduce an opt-in, programmatic v2 plan for a single, same-cut Silver equijoin. Require coverage for every relevant match population and evidence that the declared multiplicity holds. Start with forward many-to-one inner and left joins plus bounded anti-joins. Join rehearsals have a later gate of their own.

## Alternatives

- Silently extending v2 would change accepted bytes and the meaning of old catalog identities.
- Inferring relationships from equal representations conflates unrelated identity domains.
- Enabling arbitrary joins first leaves fan-out, absence and publication semantics undefined.

## Consequences and rollback

Pair validation becomes part of every protected entry point. A valid hand-authored fixture supports development without a local Wesley checkout. The publisher can disable v2 independently of v1. Once disabled, v2 requests must fail explicitly. Roll back a companion by selecting an earlier approved pair and re-evaluating dependent claims.

**Ratification evidence** — J01–J08 with a cross-repository fixture and a v1 regression suite. Revisit the sidecar at the next negotiated catalog major version. Broader joins need additional witnesses.
