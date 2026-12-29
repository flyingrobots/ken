---
title: "RFC 11 — Wesley evidence metadata and bounded joins"
summary: "Defines a catalog companion, a versioned equijoin subset and the witnesses needed to preserve grain, establish absence and control disclosure."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: draft
authors:
  - OpenAI Codex
---

# RFC 11 — Wesley evidence metadata and bounded joins

**Proposed.** A buyer asks which customers placed no orders. The attachment contains a customer roster and only the orders that shipped. An ordinary anti-join would quietly classify customers whose orders are still pending as nonbuyers. KEN must either establish coverage for all orders in the question or ask the narrower question about shipped orders under a new query identity. Even a correct list of nonbuyers needs permission to leave the publisher.

This proposal extends RFCs 00, 01 and 03 under an opt-in profile. The ratified G0 grammar stays intact. [RFC 10](rfc-10-evidence-footprints.md) supplies the rules for completeness. [RFC 12](rfc-12-disclosure.md) governs what may leave the publisher.

## Who can assert what?

| Authority | What it contributes | What still requires evidence |
|---|---|---|
| Wesley | Resolved types, fields, nullability, directive applications, key order and structural references | Whether actual records respect the declared relationship |
| KEN catalog profile | Domains of identity, privacy units, field roles, relationship semantics and measure laws | Which records exist at the selected cut |
| Provider and trusted verifier | Cut identity, resolution, complete populations or key ranges, observed multiplicities | Permission to relate those records or release the association |
| Publisher | Recipient, purpose, allowed relationships, disclosure policy and prior releases | Coverage and calculation validity |

A customer identifier from one tenant cannot match a customer identifier from another merely because both are strings. A field-level read grant also cannot authorize a new association. The execution environment must name the permitted relationship and operation before access.

## J01 · Add a companion to the existing catalog

In the supplied tree, `crates/ken-catalog/src/catalog.rs` rejects unknown fields and law IDs. Its `compat.rs` keeps version domains separate. Preserve those readers, writers and test vectors. Supply a second strict document, `ken.evidence-catalog/v1`, referencing the digest of the unchanged `wesley-data-catalog/v2` catalog. The authority accepting this pair must pin both digests. A document author cannot gain permission by changing a classification and recomputing its digest.

The following example models two Silver relations with non-null `id` grains. The digest is illustrative. The complete companion covers every field in this example's base catalog.

```json
{
  "format": "ken.evidence-catalog/v1",
  "baseCatalogDigest": "0000000000000000000000000000000000000000000000000000000000000000",
  "relations": {
    "Customer": {
      "privacyUnit": {"domain": "storeA.customer/v1", "key": ["id"]},
      "fields": {
        "id": {"nullable": false, "domain": "storeA.customer/v1", "roles": ["pseudonymous"]},
        "region": {"nullable": false, "domain": null, "roles": ["quasi"]}
      }
    },
    "Order": {
      "privacyUnit": {"domain": "storeA.customer/v1", "key": ["buyer"]},
      "fields": {
        "buyer": {"nullable": true, "domain": "storeA.customer/v1", "roles": ["pseudonymous"]},
        "cents": {"nullable": false, "domain": null, "roles": ["sensitive"]},
        "id": {"nullable": false, "domain": "storeA.order/v1", "roles": ["pseudonymous"]}
      }
    }
  },
  "relationships": {
    "purchase": {
      "from": {"relation": "Order", "key": ["buyer"]},
      "to": {"relation": "Customer", "key": ["id"]},
      "cardinality": "MANY_TO_ONE",
      "alignment": "SAME_CUT",
      "roles": ["sensitive"]
    }
  }
}
```

Use the format string as the digest domain with G0 framing through `ken-canon`. Use strict JSON and exact object member sets, sort unique role tags by UTF-8, and preserve tuple order. Require nonempty identifiers, a lowercase 64-hex base digest, complete relation and field maps, and exact references into that catalog. Reject duplicates, unknown members or tags, nullable grain components, empty keys, repeated components, contradictory declarations and unresolved references. The profile must define the scope and version of each identity domain, including tenant and token namespace. Composite keys must include all isolation dimensions unless the domain itself is scoped to a single partition.

Role sets are nonempty. `direct` identifies a subject, `pseudonymous` enables matching through a token, `quasi` can distinguish a subject in combination and `sensitive` marks protected information. These four tags may coexist. `public` and `unknown` each appear alone. Public classification of one field grants no permission to release an association. A missing or incomplete policy assessment cannot become `Allow` by omission.

A null domain means no identity comparison. A null `privacyUnit` means no established counting unit. Its non-null form declares an ordered field tuple in a named subject domain. A row with a null component lacks a resolved unit. It cannot be counted as a distinct person or silently discarded to satisfy a disclosure threshold. In this example two orders from one buyer count as two orders and at most one known buyer.

Legacy catalogs retain their existing query path. Protected operations lacking a required companion return `RequiresEvidence`. Malformed or mismatched companions are rejected. Rollback selects the legacy profile only for legacy requests. Never strip a required companion to get a permitted result.

## J02 · Lower once in the owning profile

Wesley's [SemanticProfile](https://github.com/flyingrobots/wesley/blob/14459b406629f06936de58750c2b72d9485bc83b/crates/wesley-core/src/semantic_profile.rs#L14-L53) lets a consumer own validation and normalization. [Wesley IR](https://github.com/flyingrobots/wesley/blob/14459b406629f06936de58750c2b72d9485bc83b/crates/wesley-ir/src/ir.rs#L230-L295) carries type and field directives. The proposed KEN profile consumes these structures. No KEN-specific authorization engine belongs in Wesley.

This SDL fragment illustrates a proposed vocabulary. Directive definitions, the base catalog mapping and existing measure declarations are omitted.

```graphql
type Customer @kenUnit(domain: "storeA.customer/v1", key: ["id"]) {
  id: ID! @kenField(domain: "storeA.customer/v1", roles: [PSEUDONYMOUS])
  region: String! @kenField(roles: [QUASI])
}

type Order
  @kenUnit(domain: "storeA.customer/v1", key: ["buyer"])
  @kenLink(name: "purchase", key: ["buyer"], to: "Customer", target: ["id"],
           cardinality: MANY_TO_ONE, alignment: SAME_CUT, roles: [SENSITIVE]) {
  id: ID! @kenField(domain: "storeA.order/v1", roles: [PSEUDONYMOUS])
  buyer: ID @kenField(domain: "storeA.customer/v1", roles: [PSEUDONYMOUS])
  cents: Int! @kenField(roles: [SENSITIVE])
}
```

Resolve coordinates to the base relation names and field IDs, derive nullability from SDL, lower enum spellings to the corresponding role strings, and materialize absent domains as JSON null. Keep the existing G0 `@measure` and `@temporal` contracts. An unclassified field gets the explicit unknown role. Never infer public status from a missing annotation. Validate the output independently in KEN. Pin cross-repository fixtures through a published interface, with no sibling checkout requirement. A hand-authored companion passing the same validation can bootstrap this path before the emitter ships.

## J03 · Gate the operator by version

The supplied `ken-compiler/src/ir.rs` has six relational operators. Its SQL parser consumes one source and rejects trailing tokens. Keep both v1 frontends closed. Introduce a separate programmatic `data-query-ir/v2` root under `ken.exec/v2`. SQL syntax is deferred. The new root binds the companion digest alongside the v1 plan inputs. The selected cut stays outside query identity.

The proposed node has required members `op = join`, `kind = inner | left | anti`, `relationship`, `direction = forward | reverse`, `left`, `right` and an ordered list of `{leftField, rightField}` equality pairs. Operands are two different Silver scans with optional supported local filters. Allow one join per plan. Resolve field references by side and field ID. The ordered equality pairs must match the complete declared key mapping in the selected direction, with no missing, repeated or extra pair. Outer projections must have unique aliases. Preserve the distinction between a filter inside the right input and a filter after null extension.

Inner and left joins follow the declared many-to-one direction. The target key must equal the entire declared grain. Only anti-joins may reverse direction. Require identical physical key representations, compatible nominal types and matching non-null identity domains component by component. The initial profile compares strings by exact UTF-8 bytes and exact integers by value. Reject implicit casts, locale folding, floating keys, arbitrary predicates, cross-provider joins, range joins and unsupported cardinalities before history I/O.

## J04 · Establish a complete match population

For an authorized plan let L be the complete left population after resolution and local filtering. K contains every distinct, non-null join tuple in L. For each k in K, require all qualifying right rows at k, including evidence for zero matches. Full right coverage is sufficient. A trusted key-restricted witness can be smaller. An empty, demonstrably complete L needs no right row scan, though the relationship still needs authorization.

1. Static analysis derives obligations for both inputs, including predicate fields, hidden keys, resolution, match coverage and alignment. The analysis reads no provider data.
2. An independently authorized and budgeted evidence producer can resolve L, derive K and collect right-side witnesses. Offline admission uses only available validated evidence. It cannot discover new coverage by scanning an uncertified subset.
3. Verify that K equals the distinct non-null key projection of the complete L, including keys of rows that will disappear from the output. A witness covering only A cannot discharge a demand for A and B. Bind the witness to both qualified relations, provider and namespace, the same native cut, resolution profile, effective window, scope, branch, both catalog digests, normalized predicates, key domains, K, multiplicities and obligation identity. Verify the issuer or independently reconstruct the covered range from authorized committed evidence. A count or two nonempty strings in the existing `ObligationEvidence` structure cannot establish completeness.
4. Mark an obligation `Established` only after verification. Missing coverage yields `RequiresEvidence`. A contradicted cardinality or alignment yields `Rejected`. Only a fully admitted plan may run. Recheck the inputs against the admitted identities at execution.

Equal timestamps across different cuts never establish alignment. A restricted population may answer a question explicitly scoped to that population. It cannot establish absence in a broader one.

## J05–J06 · Preserve multiplicity and distinguish missing values

For each left row use the complete right bag for its key. Any null key component makes equality unknown, so that row has no match under this operator. A missing value due to redaction is unavailable evidence, never SQL null.

| Right matches | Inner | Left | Anti |
|---|---|---|---|
| Zero, established | Drop left row | Emit once with null right fields | Emit left row once |
| One | Emit pair once | Emit pair once | Drop left row |
| Multiple | Reject | Reject | Drop left row for reverse anti, reject a violated forward key |
| Unknown | Block | Block | Block |

Preserve each distinct left grain even if projection later makes rows look identical. With repeated buyers, aggregating a customer-level balance after joining it to orders would count that balance once per order. Initially refuse such right-side measure rollups. Apply RFC 01 independently to every left-side rollup. A preserved left grain alone cannot discharge a disjointness obligation.

Return matched lineage for both sides. For unmatched output bind the left lineage and the verified absence witness or null-key reason. Track the match state separately because a matched field can itself be null. Apply a deterministic tie-break using canonical left grain, then match state and right grain, before any order-sensitive limit. Include these dependencies in the footprint even if the user hides the keys.

## J07–J08 · Recheck every branch and every release

The [first portable replay profile](rfc-13-portable-replay.md) excludes join rehearsals. Keep that refusal until the v2 branch extension can pass J07. Retraction can restore an older buyer, changing K even when the order total stays constant. Resolve both inputs at the branch, regenerate the affected obligations and refuse stale witnesses. Bind the resulting derivation to its branch, sidecar and verified coverage under a versioned receipt. Preserve v1 receipt identities.

Use a proposed `ken.join-receipt/v1` domain for this extension. Commit to the v2 IR digest, ordered input subjects, both catalog identities, scope, numeric and execution profiles, relationship and direction, coverage decision, match evidence, typed result and lineage. Use an explicit observed or hypothetical subject. Only a hypothetical subject carries a scenario digest and its baseline receipt identity. Keep invocation metadata outside this identity. Rebuild membership and evidence during verification. An unchanged total with different absence evidence must change this receipt.

Treat key equality, membership, absence, null extension, counts, ordering and lineage as observable information. Propagate relationship sensitivity even through projections that omit both identifiers. Apply [disclosure analysis](rfc-12-disclosure.md) across prior releases that share a domain or can otherwise be linked. Only `Allow` may publish. `Review` and `Deny` both withhold bytes. Keep private key sets and revealing witness details out of recipient diagnostics.

Bound both scans, distinct tuples, witness bytes, comparisons, working memory and emitted rows. Propagate cancellation during evidence collection and execution. Exhaustion returns a typed failure with no complete receipt.

## Acceptance fixtures

Use customers A, B, C and orders (1, A, 100), (2, A, 200), (3, null, 300), in cents. One committed cut covers both relations. Order 2 has an earlier eligible assertion for B superseded by the assertion for A. The base catalog permits summing cents across order IDs.

| Family | Observable result |
|---|---|
| J01 | Base v2 digest stays fixed. A role change alters the companion digest. A stale base or duplicate key refuses loading. |
| J02 | Wesley and hand-authored fixtures normalize identically. Swapping composite key order breaks the relationship check. Missing roles never confer release permission. |
| J03 | A v1 join, mismatched tenant or floating key causes zero scans. A legal v2 node reaches evidence admission. |
| J04 | Omit coverage for B in the reverse anti-join and receive `RequiresEvidence`. Supply a different right cut and receive `Rejected`. |
| J05 | Forward inner emits orders 1 and 2 with sum 300. Left emits all three with sum 600. Duplicate customer A fails before aggregation. |
| J06 | Reverse anti emits B and C once each. Forward anti emits order 3. A missing buyer due to redaction cannot produce that answer. |
| J07 | Restoring buyer B on order 2 changes reverse anti to C alone. A policy forbidding membership release blocks export even with no key in the projection. |
| J08 | Compare shuffled inputs with an independent nested-loop oracle. Canonical output and lineage agree. Cancel during index build or exceed one distinct key of budget on three keys and receive no partial success. |
