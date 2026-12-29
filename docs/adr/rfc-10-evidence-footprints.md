---
title: "RFC 10 — Evidence footprints and query completeness"
summary: "How KEN decides which questions a portable artifact can answer exactly."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: draft
authors: [OpenAI Codex]
---

# RFC 10 — Evidence footprints and query completeness

**Proposal for review.** Extend S05 admission with a proof obligation for each requested observation. Give a recipient an exact answer when the artifact supports it, or an explanation of what is missing when it does not. All identifiers introduced here are proposals. The contract applies only to the new evidence profile.

## A question the author never asked

The repository's frozen `gh_profile_repo_daily` fixture contains two KEN rows. Their view counts are 240 and 90. Suppose a publisher includes those rows with verified coverage for that repository on January 1 and 2, 2026. The recipient asks a new question.

```sql
SELECT repo, SUM(views) AS views
FROM gh_profile_repo_daily
WHERE repo = 'flyingrobots/ken'
  AND day >= '2026-01-01' AND day < '2026-01-03'
GROUP BY repo
```

**330 views** is an exact answer for that interval at the named cut. Change the upper bound to January 4. The bytes still sum to 330. The artifact cannot distinguish an empty January 3 from an omitted day with 70 views. Refuse the wider claim. A trusted extension of the coverage through January 3, including an empty day, would suffice. The actual frozen fixture has no KEN row that day. The 70-view KEN row is a deliberately different hypothetical history.

A third question asks for the underlying corrections to January 2. Resolved daily totals alone cannot answer that question, even over the shorter interval. Publishing the original observations would require a separate disclosure decision.

This example distinguishes four properties.

| Property | What establishes it |
|---|---|
| Transport integrity | The declared files match their manifest. |
| Query completeness | The available evidence suffices for a particular observation at a specified cut. |
| Reproduction | Executing an admitted plan yields the claimed result and, where requested, lineage. |
| Authority to disclose | The publisher may give this audience the exact proposed bytes in light of previous releases. |

None implies the next. A cut describes what the provider had recorded. A completeness claim relative to it cannot establish what actually happened in the world.

## 1. Semantics

Let `C` fix the provider, namespace, cut, resolution rules, population, catalog, parameters and semantic profiles. Let `V` expose the *usable* observations and verified coverage claims in an artifact. A hidden blob's digest does not provide the contents to a query. Let `O` include the requested operation, query, comparison or overlay, and observable outputs. Result values, row multiplicity, order, lineage and per-grain explanations are distinct outputs.

Let v be the observations actually released. Treat opaque digests as binding guards, never as a semantic lookup table of possible hidden histories. A necessary condition for exact answerability is that all admissible completions of v agree on the requested observations.

```text
for every H1, H2 admitted by C:
    V(H1) = V(H2) = v  implies  O(H1) = O(H2)
```

KEN also requires a supported constructive plan over the evidence, a consistent set of trusted premises, lawful aggregation, authorized access and sufficient execution resources. Contradictory premises cannot establish a claim by vacuous implication. A timeout is never evidence of impossibility.

This formulation borrows [view determinacy](https://users.softlab.ntua.gr/facilities/public/AD/foto/det.pdf) and [completeness of queries over incomplete databases](https://www.vldb.org/pvldb/vol4/p749-razniewski.pdf). KEN adds the operation, historical resolution, bags, ordering, evidence identity and numerical profile. The first implementation deliberately accepts a conservative subset. Failure to find a plan leaves an obligation open unless the operation is unsupported or unlawful.

### Three different records

1. A **footprint** states what a plan may depend on, including ranges in which no rows were found. Derive it from typed IR before scanning.
2. A **coverage manifest** states which observations are available and where the provider or an authorized verifier establishes completeness. Bind each claim to its evidence.
3. A **trace** records what the engine actually read. Use it to check implementation conformance and explain one run. Never infer range completeness from an empty trace or reuse the trace as a bound for a different branch.

For an admitted plan, every actual dependency must fall within the conservative footprint, and every requirement must have a verified discharge. A scan may physically read more bytes than the logical footprint. Authorization and resource checks also cover those physical reads. Pushdown needs the same guarantees.

### A coverage decision is about one subject

A summary label such as `full`, `derived` or `redacted` may help a reader navigate an attachment. Keep these labels descriptive. Compute a decision for the exact request even when the carrier says `full`. A redacted publication can be complete for its own public cut. Reporting what is known about that cut must not imply access to its private parent.

Consider the same two rows under three claims.

| Question | What KEN can say |
|---|---|
| What is the sum of these visible rows? | 330 over the released rows, with the scope stated. |
| Is that the total for both days at the source? | 330 only with independently established source coverage over those days. |
| Did a named person view this repository? | Aggregate counts cannot determine that fact. Access and disclosure checks still apply before returning any detail. |

If a request for the source total lacks coverage, the reader may offer a separately labeled calculation over the released rows. It needs a new subject and receipt. Never silently rewrite the user's question. When a policy forbids revealing the cause, return a generic unavailable state instead of listing a sensitive missing key.

## 2. Proposed records and trust

Keep the v1 query, catalog and derivation domains intact. The following records are independently versioned. Encode names in lower camel case, use explicit arrays for collections, reject unknown or duplicate fields, and follow G0 canonicalization. Each literal format tag is also its digest domain. Compute the digest over the record excluding its own digest, signatures and operational metadata. Canonical named sets sort by UTF-8 identifier, then canonical bytes. Reject duplicate IDs. Preserve grain, sort and operand order. Use the existing tagged exact values. Avoid implicit time zones, collation or currency conversion.

| Record | Required semantic content |
|---|---|
| `ken.evidence-footprint/v1` | Operation and requested observations, subject, typed IR digest including parameters, rule-set version, normalized requirements and their IR paths, optional scenario or second subject, explicit plan alternatives. |
| `ken.coverage-manifest/v1` | Subject, typed segment descriptors, local content references, evidence for coverage claims, issuer and verifier profile identifiers. An unresolved external reference cannot supply an offline witness. |
| `ken.coverage-decision/v1` | Footprint and manifest digests, admission policy and trust-profile digests, selected alternative, status, ordered obligation IDs with reason codes and accepted witness digests. A private decision can contain sensitive predicates. |
| `ken.coverage-witness/v1` | Subject, claim kind and normalized domain, result of the check, covered content digests, check version and authority reference. Authentication or local derivation evidence is checked separately. |

A coverage witness identifies an attested segment independently of any later question. Admission binds that witness to the particular requirement it discharges. For data-dependent demands such as a join key set, also bind the instantiated requirement and its derivation. Neither the witness nor the footprint refers to its own future decision.

The **subject** binds provider kind and namespace, native cut digest, resolver version, catalog digest, [evidence catalog](rfc-11-wesley-joins.md) digest, numeric profile ID and digest, execution profile and population/scope digest. Each segment identifies layer, relation, ordered grain, field set, row domain, temporal axis and completeness kind. Multi-input operations carry ordered subjects. A receipt for one audience or predicate cannot discharge a different scope by string similarity.

A **requirement** contains an ID, IR node path, kind, relation and layer, grain, typed field references, population domain and qualifiers. Derive the ID from its canonical content excluding the ID under `ken.evidence-requirement/v1`. Reuse identical requirements only when all semantic fields agree. Bound decoding depth, bytes, segments, proof steps and sort work before allocation. Freeze exact field schemas, limits and independent canonical vectors before declaring wire compatibility.

The following is a human-readable requirement excerpt for the example. The comparison uses canonical ISO day strings under the declared day ordering.

```json
{
  "kind": "CompleteRange",
  "relation": "gh_profile_repo_daily",
  "layer": "silver",
  "grain": ["day", "repo"],
  "fields": ["day", "repo", "views"],
  "domain": {
    "equal": {"repo": "flyingrobots/ken"},
    "interval": {"field": "day", "lowerInclusive": "2026-01-01", "upperExclusive": "2026-01-03"},
    "temporalRole": "EVENT_TIME"
  }
}
```

### Who can establish completeness?

- **Reconstructed** — A trusted adapter independently verifies the declared source coverage and cut inventory, reads every required committed prefix, resolves it, and matches the resulting segment. Verifying all *listed* files establishes only that inventory. The inventory itself needs an authoritative scope.
- **Attested** — A verifier explicitly trusted for this provider, population and claim authenticates the exact segment, predicate, fields, resolution and cut. Display this dependency as an attestation. An embedded key cannot authorize itself.
- **Unestablished** — The issuer is unknown, history is unavailable, an attestation is stale under the selected trust policy, or only the content digest is present. Require evidence. Malformed, contradictory or failed verification is a rejection.

An offline verifier may use a pinned trust snapshot. It records that snapshot's identity and validity horizon. If present-day authorization or revocation freshness is required but unavailable, refuse that claim. The policy for publishing the file remains separate.

## 3. Deriving the footprint

Walk backward from the requested outputs, carrying a typed domain and the required attributes of each node. Expand aliases to resolved input IDs. Visit every expression branch conservatively and preserve hidden dependencies that affect membership, order, numerical reduction or evidence.

| IR node or operation | Required evidence |
|---|---|
| Scan | Population, projected fields, grain, multiplicity and layer at the exact cut. Silver needs resolved coverage. Source replay additionally needs resolution inputs. Gold needs its derivation or an admitted sufficient-statistics plan. |
| Filter | Predicate fields, NULL behavior and coverage of every candidate that could pass. Push a condition through a child only under a proven equivalent rewrite. A post-group filter cannot narrow the original population by itself. |
| Project | All operands of the requested expressions, plus hidden keys needed for grouping, ranking, explanation and subsequent operations. |
| Group | Keys, measure operands, complete membership of every relevant group and coverage of which groups exist. COUNT(*) requires multiplicity. COUNT(x) also requires nullability. SUM requires applicable additivity and disjointness. |
| Sort and Limit | Ordering, null placement, tie inputs, and all competing rows. First profile requires complete competitors. An unordered LIMIT with no guaranteed canonical order cannot certify a particular subset. |
| WHY | Resolution evidence for the requested selector, including the relevant considered, winning, excluded, retracted and tombstoned states. A winning reference alone cannot explain why a competing assertion lost. |
| EXPLAIN DELTA | Separate complete derivations for ordered before/after subjects. Per-grain attribution needs both populations, transitions and compatible contracts. Aggregate equality cannot establish evidence equality. |
| Source rehearsal | All affected candidates, retraction targets and competing winners, followed by the downstream footprint for the new branch. A fact can move into a previously empty group. See [RFC 13](rfc-13-portable-replay.md). |
| Join | Only in the proposed v2 extension. Require complete match domains and the appropriate multiplicity and relationship checks. See [RFC 11](rfc-11-wesley-joins.md). |

**Selection rules.** The first solver handles conjunctions of typed equality, bounded finite key sets and half-open ranges over the same declared axis. Split finite sets into disjoint cells subject to the work budget. Intersect constraints on the same attribute, retaining typed NULL as a separate case. For OR, NOT, LIKE, expressions or collations outside the fragment, widen to the whole input and run the original supported expression there. If that input is unavailable, report the missing evidence. Unsupported execution operators are rejected. Never treat an unrecognized predicate as an empty range.

**Resolution comes before filtering.** A correction may change the date, membership or measured value. Coverage over raw rows whose original dates match a predicate cannot establish coverage over resolved facts. Use complete Silver coverage for ordinary value queries or replay the resolver on the required closed history. Keep observation time and event time separate.

**Ordering matters.** Include every field consumed by the executor's tie rule. If tied output rows have different evidence and order affects the requested observation, require a total order or refuse. A profile-specific left-to-right binary64 reduction cannot be regrouped as if it were exact arithmetic.

## 4. Discharging obligations

Use the current compiler's `Established`, `RequiresEvidence` and `Rejected` vocabulary. A static error stops before any provider scan. Provider verification is an explicit, separately authorized and budgeted step, outside the pure admission function.

```text
analyze(request, contracts):
    validate IR version, type laws, operation and scope
    derive a bounded ordered list of complete candidate plans
    return requirements for each plan, or a typed refusal

decide(footprint, verified_manifest, trust):
    reject malformed inputs, contradictory coverage or binding mismatches
    for plan in canonical preference order:
        bind each need to verified, compatible segments
        require a coverage proof for every demanded cell
        require a lawful method for combining selected segments
        if all needs hold, return Established with plan and witnesses
    if some plan remains possible, return RequiresEvidence with gaps
    otherwise return Rejected with reason
```

A demand over `[a,c)` is covered by compatible complete segments over `[a,b)` and `[b,c)`. Partition at all endpoints, verify every cell, reject gaps and count each fact once. Select one verified supplier per cell using canonical segment ID order. Overlap with conflicting records is an error. Never concatenate overlapping aggregates. Reconstructing a row from different projections requires a proven lossless common key and identical snapshot, population and multiplicity. Otherwise require one segment with all fields. Joining projections is also subject to linkage policy.

The fallback plan is complete raw or resolved input at the requested layer. An optional rewrite can combine complete, non-overlapping exact partial sums and non-null counts with compatible population and unit. The average of cohorts with statistics `(1,2)` and `(9,10)` is `10/12 = 5/6`. Finalized averages alone cannot discharge that plan. Zero count gives NULL under the declared policy. Carry sufficient state for empty versus all-NULL groups. A values-only rewrite cannot satisfy source lineage or a retraction. KEN's `canonical_result_digest_hex` includes evidence references. For a values-only comparison use the new domain `ken.observed-values/v1` over typed output schema, order semantics, profile digests and the canonical typed row values with multiplicity, excluding evidence references. Preserve the declared result order, or sort unordered bags by canonical row bytes. Bind the compared questions separately in the coverage decision. Equality here makes no claim of identical result receipts. Any derivation over newly released cells has its own cut and evidence IDs. Distinct, order statistics and unsupported rewrites require the full admitted input.

Admission creates a new checked execution context tied to the exact IR, subjects, evidence, selected plan and permitted observations. Recheck these at dispatch. An existing public `AdmittedPlan` value or caller-provided verifier name alone cannot authorize this path. Budget exhaustion, cancellation, access denial and runtime divergence produce no complete result. Apply the publication policy before exposing even a refusal that might identify a protected subject.

## 5. Observable outcomes and acceptance

| ID | Acceptance test |
|---|---|
| EF01 | The six v1 nodes and all their supported expressions yield a stable footprint. Adding a filter on an unprojected field adds that field. Changing a parameter changes the bound request. |
| EF02 | The two-day fixture yields 330. A wider query requests coverage. A complete empty extension establishes 330. A missing middle interval blocks. |
| EF03 | Adjacent partitions combine. Duplicate overlap is counted once. Conflicting complete cells, wrong units and mixed temporal roles fail. |
| EF04 | Missing or untrusted attestations cannot establish coverage. Alter any subject field or evidence content and the old verified decision cannot be reused. |
| EF05 | Exact sufficient statistics yield 5/6. Finalized rates, unknown overlap and reordered binary64 partials fail that rewrite. |
| EF06 | A one-row preview cannot prove a top-one result. A late competitor changes the winner. Ambiguous lineage ties refuse a deterministic claim. |
| EF07 | Value coverage succeeds while WHY, per-grain delta and source rehearsal request additional history. Redacted evidence never silently becomes absent. |
| EF08 | Static denial invokes no scan. Refusal, cancellation and budget loss emit no complete receipt. A changed plan cannot execute using the earlier decision. |
| EF09 | Bounded differential tests compare every admitted answer and its declared observations with a complete reference. Verify actual dependencies against the footprint and retain minimized counterexamples. |
| EF10 | A file may reproduce the requested answer and still fail the [release gate](rfc-12-disclosure.md). The consumer sees only permitted output and diagnostics. |

These probes extend S05, E21–E24 and W02. They leave the historical G6 exam record unchanged. See the [verification matrix](../topics/verification/evidence-exam.md) for independent oracles and release gates.
