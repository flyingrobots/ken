---
title: "RFC 12 — Disclosure analysis and release composition"
summary: "Decide what may leave the publisher, including what several files reveal together."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: draft
authors:
  - OpenAI Codex
---

# RFC 12 — Disclosure analysis and release composition

**Proposed decision.** A publisher MUST check the exact bytes it will release against the disclosures already available to the audience. The check runs before the first byte crosses the trust boundary. An offline copy gives its holder the ability to inspect every embedded field and run different code over it.

A payroll report totals $12,450,000 for 100 employees. A rehearsal removes one employee and totals $12,265,000. If the other contributions are unchanged, the two totals disclose $185,000 for the removed employee. No individual salary column, small displayed group or SQL join was necessary. A disabled checkbox cannot fix these two files.

## 1. What a decision means

[Query coverage](rfc-10-evidence-footprints.md) asks whether available evidence suffices for a particular claim. Disclosure analysis asks what a recipient could learn from a proposed release, including by combining it with other information. A release can pass the first check and fail the second. Even an incomplete result can disclose protected facts.

Consider everything the candidate discloses, the audience's relevant release history and the declared auxiliary knowledge. If every source history consistent with those observations agrees on a forbidden fact, that fact is disclosed. Uncertainty about its exact value can still leave an unacceptable inference. The proposed release profile checks a bounded set of explicit rules. It makes **no claim of anonymity, legal compliance or resistance to arbitrary background knowledge**.

The threat model includes inspecting and modifying readers, extracting payloads, collaborating recipients, recombining old and new releases, and matching known external data. The trusted side includes the policy owner, source adapters, projection builder, managed publisher and its protected ledger. Compromised publishers, unrecorded exports and unknown auxiliary datasets fall outside the model. If a required assumption cannot be established, the publisher stops.

| Question | Owner | Effect |
|---|---|---|
| Is the requested operation supported over the declared evidence? | KEN admission | Only `Established` supports the corresponding verified claim. |
| May this principal access the input, history, relationship and output? | Source and authorization policy | Check each privilege independently, before the corresponding access. |
| May these exact bytes go to this audience for this purpose now? | Publisher | Only a fresh, committed `Allow` can lead to delivery. |

In the supplied checkout, `crates/ken-workbench/src/sql_tab.rs::authorize_export` checks the session. `crates/ken-workbench/src/inspector.rs` can replace individual references with `<unauthorized>` while retaining link counts, transition kinds and grain keys. `crates/ken-bundle/src/bundle.rs::export_bundle` packages caller-supplied bytes. Preserve these contracts. A managed export adds a release gate above them. Limit access to source credentials and private staging to the trusted service. A person who already holds unrestricted files can copy them outside KEN.

## 2. Policy and authority (DC01)

The [Wesley sidecar](rfc-11-wesley-joins.md) describes data properties. A separately trusted policy owner supplies `ken.release-policy/v1`. A label in an uploaded catalog cannot grant authority. A policy binds all of the following.

- A policy ID, revision, issuing authority, effective interval, permitted principals, destination, audience, purpose and distribution conditions.
- The base catalog and sidecar digests, provider namespaces, permitted cut scopes, unit of protection and identity domains.
- A positive list of exportable fields, relationships, transformations, operations, output shapes, templates and auxiliary knowledge assumptions.
- The applicable composition domain, minimum distinct units where relevant, contribution limits, protected facts, review triggers and analysis limits.

Missing authorization or a forbidden disclosure yields `Deny`. An unknown classification, unresolved audience overlap, missing history, unsupported analysis or exhausted analysis budget yields `Review`. A known prohibition wins over uncertainty. Both outcomes block release. A reviewer may correct evidence, narrow the artifact or authorize a new policy through the policy owner's process. The publisher then evaluates again. There is no override that mutates a failed verdict into an approval.

A release MUST fit one approved mode.

| Mode | Permitted output |
|---|---|
| Public material | Only positively classified public data and approved relationships, including metadata and historical versions. |
| Full disclosure | The audience is explicitly entitled to everything shipped, including all linkages and unrestricted local reuse within the threat model. If the issuer needs enforceable future restrictions, use a controlled service instead. |
| Restricted aggregate | Only the fixed exact-sum family in section 4 and its approved public labels. The underlying rows stay private. |

The first two modes still enter composition history. Prior public or full releases relevant to a restricted measure must be modeled as known information. Incompatible or unbounded inputs block automatic approval.

## 3. Build a new publication (DC02–DC03)

Start with an empty output and a pinned, approved renderer. Lower source fields to a typed projection. Propagate classifications and identity domains through value expressions, predicates, group keys, ordering, ranking, join existence, suppression and error paths. For example, a public name filtered by a private diagnosis discloses a relationship even when the diagnosis is absent from the result schema.

| Surface | Required treatment |
|---|---|
| Rows and explanations | Check direct identifiers, quasi-identifier combinations, tokens, free text, history, tombstones, exclusions, hover cards, branch notes, transitions and missing groups. |
| Association | Check key equality, combined attributes, temporal proximity, join presence or absence and any new association against the allowed relationships. |
| Metadata | Check query literals, field names, paths, scenario labels, author fields, counts, lengths, source coordinates, error details and IDs. |
| Package | Check every file, including the HTML source, inline data, fallback text, scripts, WASM, secondary exports and nested payloads. Reject unrecognized attachments and arbitrary publisher-supplied code. |

The builder records a private inventory of logical locations, content types, transformations, source dependencies, classifications and final byte identities. Reparse the staged package with bounded readers and compare it with a deterministic rebuild from approved inputs. Refuse unaccounted bytes, trailing content, unused blobs and hidden alternative representations. Strip access tokens, private URLs and credentials in every mode. The inventory itself can contain PII.

Stable pseudonyms, source digests, row hashes and parent references can link releases. Treat them as potential join keys even when the reader lacks a join operator. A digest is never sufficient de-identification. Default to omitting private commitments. If equality across releases is necessary, require explicit permission for that association. Changing an identifier cannot eliminate linkage through remaining attributes.

For restricted aggregate publication, construct a **new cut** of permitted aggregate cells and recompute the distributable claim over it. Preserve the private derivation and mapping in the trusted system. A recipient can replay computations on released cells. That does not independently reproduce the original private aggregation. A branch that needs a forbidden parent link cannot be exported as a fully replayable branch. Offer a separately evaluated summary or refuse it.

## 4. A bounded exact-sum rule (DC04–DC05)

This mode requires prior policy approval of the specific risk model. It detects small groups isolated by membership differences across a finite set of releases. It does not supply a general privacy guarantee.

1. Fix one frozen population, one protection unit, one exact additive measure in integer minor units, one value per unit and one time basis. Require a common inclusive interval of permissible values [l, u] with l < u and an integer threshold k ≥ 2. Assume units can independently take any value in this interval under the approved model. Use approved, public cohort predicates independent of the private value. Permit only prespecified cells. Exclude value-dependent selection, ranking, nonlinear output, hidden membership and unmodeled external releases.
2. Internally verify a complete mapping from input grains to distinct protected units. A unit may contribute once per cell, within policy bounds. A certified per-unit preaggregation can combine several source records first. Count units, never joined rows. Unknown mappings require review. A known fan-out that breaks the bound fails. Keep SQL joins disabled for `data-query-ir/v1`. Apply the same test to proposed `data-query-ir/v2` joins and source-side joins materialized before export.
3. Build a membership vector for each unit across **all** relevant previously released and candidate cells. Each bit records whether that unit contributes to the cell. Include any modeled auxiliary totals. Remove units whose contributions are already known to the audience from the residual analysis. Store vectors only inside the protected domain.
4. Partition remaining units by identical vectors. Deny if a nonzero vector occurs fewer than the policy minimum `k` times. The zero vector contributes to none of the modeled totals. Deny undersized output cells independently, including cells with fewer than k residual units after subtracting known contributions. Bound units, cells, bytes and work before allocation and during refinement. Never truncate history to fit a limit.
5. For **each nonzero residual membership class**, privately compute its actual total S and size n. Require `n × l < S < n × u` using exact arithmetic. Deny an endpoint total even if every published cell total is interior. Reject out-of-range inputs. Check independent policy prohibitions as well. Unknown constraints, heterogeneous bounds, additional dependencies between units or information beyond the approved model require review.

The strict interior test has a narrow justification. With at least two interchangeable units, one unit can give or receive one minor unit from another while preserving the class sum. For each individual such a partner and a direction exist unless the whole class is at a common bound. This produces an alternative for each unknown individual's exact contribution while preserving all modeled sums. It does not bound the probability of any inference. Apply the rule only when other observable decision behavior and released metadata are invariant under these exchanges. Treat any additional observable predicate as a separate disclosure.

For example, let bounds be [0, 50] and k = 5. Ten units total 100. The first five also total 100. Both displayed sums are interior and the two classes each contain five members. The remaining five must all have contributed zero. The class test blocks the second report.

Units with identical vectors have equal coefficients in every linear combination of the modeled sums. The test conservatively rejects small distinguishable classes even if no particular combination isolates one. It cannot rule out inference from correlations, value distributions or undeclared prior knowledge. A minimum size alone cannot authorize a release. A stricter policy can prohibit exact publication altogether.

### Worked release trace

Assume an approved synthetic population of eleven units, no other known values, `k = 5`, a permitted value range from 0 to 50, and identical contributions across reports. Units 1–5 each contribute 20, units 6–10 each contribute 30 and unit 11 contributes 17. The units' identities and contributions remain private.

| Candidate | Units included | Sum | Nonzero class sizes after inclusion | Decision |
|---|---|---:|---|---|
| A | All eleven | 267 | 11 | Allow and record A |
| B | 1–5 | 100 | 5, 6 | Allow and record B |
| C | 6–10 | 150 | 5, 5, 1 | Deny C |

Each pair passes this example's size rule in isolation. Releasing all three reveals the last contribution since `267 − 100 − 150 = 17`. The third decision must block in every ordering. Publish B and C first and the later total A must fail. Combining all three in one HTML document also fails.

[Counterfactuals and comparisons](rfc-13-portable-replay.md) contribute cells exactly like separate files. Evaluate the baseline, proposed overlay, both sides of each comparison and any independent delta together. A branch that only removes one unit from a fixed sum triggers the singleton rule. A restored earlier winner changes the value basis and requires review outside this model. A changed cut, policy, profile or destination does not automatically start a new history. Route cross-cut comparisons to review unless the frozen population and contributions can be shown identical for the measures considered. Cross-policy comparison permission never grants release permission.

### Scope of the guarantee

For the restricted profile, evaluate the fixed query family before releasing any recipient-controlled input. An arbitrary local query on permitted aggregate cells can combine those cells but cannot rely on unpublished rows. The class calculation already treats the entire set of released cells as available for local processing. If a report contains an extra breakdown, a contribution list, a second precision level or a comparison badge derived from private data, that information needs explicit modeling. Omit the extra output or block the release if it falls outside this profile.

Consider two individually approved files with the same worker token. One contains token and department. The other contains token and compensation band. A recipient authorized only for the two marginal distributions may learn the department-to-band association. The publisher must consider the previously released mapping even if the proposed file is called a correction. If that association is forbidden, refuse the candidate or recompute a separately assessed projection without the row relationship. Renaming the token alone does not establish safety.

## 5. Commit before delivery (DC06–DC07)

A composition domain includes every release that could be combined under the declared audience and collusion model. Public releases apply to every overlapping audience. Include aliases, forwarded files within the model, imports from other publishers and prior policy revisions. Resolve all intersecting domains together. A new file name, pseudonym or ledger shard cannot reset the domain. If history is unavailable or safe separation cannot be established, return `Review`.

1. Stage immutable final bytes privately, including any signatures. Bind a publisher-issued request ID to the destination and proposed bytes. No preview, accessible path or streamed output may escape during evaluation.
2. In one serializable transaction, read the current policy, permissions, overlap index and all relevant ledger heads. Recheck authorization, classify the inventory and evaluate the union. Concurrent changes to any of these inputs invalidate the evaluation. Retry against the new snapshot or block.
3. Record the private decision. On `Allow`, atomically append the exposure and its protected membership facts to every applicable domain and create a delivery record for the same immutable bytes. Durably commit before opening an external sink. If the store cannot enforce this ordering, refuse publication.
4. Deliver only the committed bytes to the authorized destination after checking current authority and byte identity again. A superseded authorization blocks handoff. Never insert a decision record into the bytes after approval.
5. Recover any committed exposure as potentially seen, even after an interrupted delivery. An identical retry reuses the record after reauthorization. A changed subject under the same request ID fails. A retry with a new audience requires a new evaluation. An ambiguous commit blocks delivery until reconciled.

The private `ken.release-decision/v1` record for a fully staged evaluation binds the request, principal and destination, audience, purpose, policy digest, authorization snapshot, source and projected identities, coverage outcome, inventory digest, final byte digest and length, ordered domain heads read, rule version, outcome and reason codes. Its identity uses the repository's canonical framing over the record without its own digest. The exposure points to that decision. A decision never contains the resulting ledger head. For early refusals, record the phase and only the inputs actually verified, never a fabricated subject digest. Keep operational timestamps, delivery attempts and confidential witnesses in protected storage. Deleting a witness or losing a ledger backup does not erase past disclosure. Incomplete recovery blocks affected releases.

## 6. Diagnostics and acceptance (DC08)

An unprivileged caller sees a uniform `RELEASE_BLOCKED` response without names, counts, matched keys, prior releases or hidden causes. Detailed diagnostics require separate authority. Prevent repeated untrusted probes of a private policy decision by restricting submission to authorized publishers. An offline reader may display a historical statement about a release. It cannot grant new authority or spend a shared privacy budget.

| Probe | Required evidence |
|---|---|
| DC01 | A successful query with a missing export grant yields Deny. An unknown classification yields Review. Neither writes a recipient-visible byte. |
| DC02 | Put a synthetic marker in each export surface in turn. The projection removes it or blocks. A private input change preserving released cells leaves the same deterministic public payload under the same public inputs. |
| DC03 | Separate pseudonymous facts and an identity mapping require an explicit linkage grant. A disallowed association fails even with no SQL join. |
| DC04 | Five rows belonging to one person fail a five-unit rule. Unknown unit mapping blocks. A sum at the upper bound fails. Two interior totals of 100 over ten and five units also fail together because they force five zeros. |
| DC05 | Exercise all six A/B/C orderings, a single package containing all cells, the payroll rehearsal and a changed winner. Check the verdicts and absence of blocked outputs. |
| DC06 | With A recorded, race B and C in distinct overlapping audiences. At most one delivers. Missing history or budget exhaustion blocks. |
| DC07 | Interrupt before commit, after commit and during handoff. Verify zero premature bytes, persistent exposure accounting, changed-byte rejection and retry identity. |
| DC08 | Compare denial responses across protected facts. Inspect CLI, workbench, HTML, raw exports and logs. Only authorized audit records contain the detailed cause. |

## References and limits

[NIST SP 800-188, §§4.3.8–4.3.11](https://doi.org/10.6028/NIST.SP.800-188) discusses aggregation, linkage and composition. The [UK Office for National Statistics, R5](https://www.ons.gov.uk/methodology/methodologytopicsandstatisticalconcepts/disclosurecontrol/policyonprotectingconfidentialityintablesofbirthanddeathstatistics) describes disclosure by differencing. The finite rule above is a KEN proposal. Neither source endorses its thresholds. A future differential privacy profile would require a separate decision on neighboring datasets, contribution bounds, noise, accounting and repeated releases under [NIST SP 800-226](https://csrc.nist.gov/pubs/sp/800/226/final). No such guarantee is offered here.
