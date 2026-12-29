---
title: "ADR 0001 — Decide completeness for each operation"
summary: "Preserve transport integrity and add explicit, independently checked coverage."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: accepted
authors: [OpenAI Codex]
---

# ADR 0001 — Decide completeness for each operation

**Ratified by James Ross on 2026-12-29.** [RFC 10](rfc-10-evidence-footprints.md) extends S05 and W02.

## Context

A complete set of bundle entries can contain an incomplete population. A report with enough Silver evidence for a total may lack the Bronze history needed to retract a correction. The current `offline_complete` flag records whether external dependencies were declared. Existing `evidence_matches` checks IDs and nonempty strings without reconstructing the asserted property.

## Decision

Give each observation its own typed footprint and coverage decision. Preserve the old transport flag. Derive requirements before scanning. Verify claims in a separate authorized phase. A checked dispatch context binds the exact plan and evidence to the observation, with no caller-supplied path to construct an established proof.

Permit exact full-scan reconstruction or narrowly trusted attestations with explicit conditions. Admit sufficient statistics only through a named rewrite with an independent equivalence test. Absence needs a closed range or key set. Unknown coverage blocks the requested claim. A new, explicitly narrower question may be answered separately.

## Alternatives

- One artifact-wide closure label cannot distinguish the value, its provenance and its alternatives.
- Recording all observed reads misses unvisited competitors and negative facts.
- Requiring every original source byte for every question blocks legitimate aggregate-only analysis and increases disclosure.

## Consequences and rollback

The compiler maintains a restricted containment solver and can conservatively refuse valid work. The verifier gains an explicit trust configuration. Rollback disables the new profile and its verified badges. Existing v1 files keep their original interpretation. No automatic downgrade may turn a refusal into a verified result.

**Ratification evidence** — EF01–EF10, including the two-day and three-day fixture, metadata-only refusal before scans, and mutation of each binding. Revisit if independently verified provider-native coverage becomes available.
