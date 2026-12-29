---
title: "RFC 01 — Semantic Types and Lawful Aggregation"
summary: "Specifies nominal semantic types, measure additivity laws, ratio sufficient statistics, and compile-time obligation checks."
type: decision
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
status: draft
authors:
  - James Ross
  - Antigravity
---

# RFC 01 — Semantic types and lawful aggregation

Status: proposed | G0 specification, G2C/G3 implementation

## Model (S01)

A relation has a declared grain (ordered non-null key tuple for Silver), temporal roles, and fields with physical type plus semantic type. Semantic type contains quantity kind, unit, optional currency code, temporal basis, measure law and dimension dependencies. Quantity kinds are nominal: PackageFetchCount is not UniquePersonCount even though both are integers. Missing metadata means unknown, not unrestricted. Bronze row identity is native evidence identity, not the logical grain. Gold grain is its grouping tuple. No joins in v1; future joins require cardinality evidence.

Proposed SDL (integration syntax subject to Wesley directive audit):

```graphql
views: Int64! @measure(kind: "PageViewCount", unit: "count", additiveAcross: ["day", "repo"], law: SUM)
unique_visitors: Int64! @measure(kind: "UniqueVisitorCount", unit: "count", additiveAcross: [], law: NON_ADDITIVE)
day: String! @temporal(role: EVENT_TIME)
```

_Listing 1. Proposed GraphQL SDL directive syntax for semantic measures and temporal roles. Declaring `NON_ADDITIVE` on `unique_visitors` prevents unlawful summation across collapsed dimensions._

Catalog must validate every referenced dimension against the grain and reject unknown law identifiers (S01). Declared additivity is an application contract, not proof that upstream observations actually satisfy disjointness.

## Type rules (S02–S04)

For a grouping G over source grain K, collapsed dimensions are K minus G. SUM is lawful only if all collapsed dimensions are permitted by the measure law and any declared disjointness obligations are satisfied. A WHERE equality does not by itself prove disjointness; v1 conservatively retains collapsed dimensions unless a typed singleton constraint is explicitly established. COUNT(*) counts rows, never people; COUNT(field) counts non-null values. MIN/MAX preserve compatible quantity type; COUNT_DISTINCT counts distinct canonical field values, not entities unless identity is declared. Raw observation totals are explicitly observation measures and must not be labeled resolved facts. SUM on a non-additive measure fails E042. Units/currency and temporal roles must match for comparisons and arithmetic; no implicit conversion. Literals are contextually typed only when unambiguous. Unsupported arithmetic and date bucketing remain outside v1 grammar.

Ratios and averages carry sufficient statistics: numerator, denominator, compatible population/grain and zero-denominator policy. Rollup merges numerators and denominators separately, then divides; never average already finalized rates. v1 supports a declared Gold ratio derivation with explicit zero -> NULL; arbitrary ratio expressions remain deferred. Numeric profiles control arithmetic. Population and attribution metadata beyond this restricted ratio contract are future extensions.

## Obligations (S05)

Compiler outcomes: established, requires evidence, rejected. An unresolved obligation prevents executable admission; it may produce a diagnostic plan but not a successful result. Evidence must bind the exact cut, catalog and obligation. No user boolean can discharge a data-dependent obligation. Static checks happen before history I/O; data-dependent checks are separately budgeted and authorized.

## Acceptance

S01 malformed grain, unknown dimensions, incompatible law; S02 sum distinct windows fails before I/O, disjoint additive count passes, grouped singleton case conservative; S03 bytes vs milliseconds, USD vs EUR, event vs observation time reject; S04 unequal cohort ratio fixture (1/2 and 9/10 => 10/12, not 0.7), zero denominator, null inputs; S05 absent/wrong-cut obligation evidence refuses admission. Generated tests supplement independent expected values.
