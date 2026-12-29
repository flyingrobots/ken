---
title: "RFC 02 — Bunny Numerical Profiles"
summary: "Specifies exact rational/bigint and finite IEEE-754 binary64 numerical profiles and profile identity rules."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 02 — Bunny numerical profiles

Status: proposed | G0/G2A

Bunny is the specification and reference-library home for reusable numerical laws, not a mandatory implementation dependency. Audit bunny-num and related crates before choosing APIs. KEN retains SQL null, grouping and measure participation semantics.

## Exact profile (N01)

Proposed `bunny.exact/v1`: arbitrary precision signed integers; reduced rationals with positive denominator; exact comparison, add/subtract/multiply/divide, canonical tagged encoding per Gate Zero. Division by zero is a typed error at primitive level; KEN may map a declared zero-denominator aggregate to NULL before calling division. Integer AVG and even MEDIAN yield rationals; COUNT and integer SUM yield integers. No silent conversion through JS Number. Parse numeric tokens losslessly; reject unsupported literals. Budget integer bit length, rational numerator/denominator size, operation count and retained exact values before allocating. Exact arithmetic is not constant-space.

## Binary64 profile (N02)

Preserve v3 finite IEEE-754 binary64 semantics with explicit canonical traversal, round-to-nearest ties-to-even, no implicit fused multiply-add, reject nonfinite intermediate/result, normalize negative zero. A backend unable to match the required operation order refuses the profile. Parallel reduction is not lawful merely because mathematical addition is associative. Cross-profile conversion is explicit and versioned; no approximation disguised as exact parity.

## Statistics and identity (N03)

Correlation, regression, NNLS, quantiles and sketches require separately ratified algorithms, convergence/precision policies, missing-data semantics and deterministic tie-breaking. They are not v1 capabilities. Profile identity commits to the normative algorithm/version and canonical representation, not crate version alone; implementation provenance is separate. Derivation binds selected profile digest. Independent implementations must agree on exact canonical results for the profile; approximate profiles need a separate equivalence definition, not an arbitrary epsilon in exact mode.

Acceptance: N01 huge integer, rational reduction, signed zero, zero division, budget exhaustion; N02 cancellation/order, subnormal and overflow fixtures, backend refusal; N03 profile change changes derivation identity, unsupported statistic refuses. Independent Rust and TS vectors are mandatory; existing Python checker is restricted baseline only.
