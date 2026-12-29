---
title: "ADR 0004 — Give source retractions a distinct identity"
summary: "Preserve row filtering, distinguish hypothetical history and check both carriers against the same logical artifact."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: accepted
authors: [OpenAI Codex]
---

# ADR 0004 — Give source retractions a distinct identity

**Ratified by James Ross on 2026-12-29.** [RFC 13](rfc-13-portable-replay.md) extends W02, P02 and B02.

## Context

Removing a displayed group and retracting an assertion can produce different answers. Replacing 15 with its eligible predecessor 10 requires history. A claim that a browser recomputed the published derivation also depends on which engine and inputs did the work.

## Decision

Keep existing row filtering with its own label. Resolve a hypothetical assertion overlay over an immutable observed baseline, rerun the admitted plan, and issue a separate branch receipt. Pin parent, scenario, inputs, coverage, output and lineage. Require independent verification with the expected answers withheld from the evaluator.

Give the canonical v2 manifest a portable identity. HTML embeds the same bytes available in the data carrier. A separately trusted engine may extract those bytes without executing supplied code. Govern each rendered distribution by its own final byte identity. Changing a renderer can preserve artifact identity while requiring a new release decision.

## Alternatives

- Editing the original evidence loses the historical question.
- Subtracting from an aggregate misses predecessors, filter crossings and rank changes.
- Signing or hashing the package alone leaves computation unexamined.
- Including the final carrier's approval inside the bytes it approves creates a circular identity.

## Consequences and rollback

Full source replay can increase file size and disclosure. A restricted audience can instead receive a recomputed, explicitly scoped summary if approved. Disable new branch creation or the HTML target independently. Preserve read-only import and existing v1 receipts. Unsupported requests remain unavailable.

**Ratification evidence** — PR01–PR08 with the v1 compatibility fixtures, native and offline browser comparison, and an independently checked child. Joined scenarios wait for J07.
