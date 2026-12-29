---
title: "RFC 13 — Counterfactuals and portable replay"
summary: "Define what an offline reader can replay, how a source retraction changes a result, and what a newly exported branch must prove."
type: decision
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: draft
authors:
  - OpenAI Codex
---

# RFC 13 — Counterfactuals and portable replay

**Proposed extension to W02, W03, P02 and B02.** A recipient should be able to challenge a correction, see the earlier assertion become effective and return an independently replayable investigation. The reader must explain which parts of that exercise the attached evidence supports.

## 1. Two meanings of “remove” (PR01)

Suppose a complete Parley-vous cut contains two observations of item `r1` in group `g1`. Assertion `(run-a,1)` says 10. Its later correction `(run-a,2)` says 15. Another item contributes 20 to `g2`. No other items qualify. A grouped sum reports `g1 = 15` and `g2 = 20`.

| Request | Operation | Result for g1 |
|---|---|---|
| Hide the output row supported by the correction | Filter the supplied result rows | Group absent |
| Retract the correction in a hypothetical history | Resolve again, then rerun the query | 10, delta −5 |
| Retract both assertions in that history | Resolve again, then rerun the query | Group absent |
| Retract the correction with only the current winners available | Check historical coverage | RequiresEvidence |

The first row describes the existing behavior in `crates/ken-exec/src/rehearsal.rs`. Its `rehearse_with_policy_filter` drops whole baseline rows whose evidence references intersect a retraction set. A grouped row can contain references from many items. Keep that API and the `ken.rehearsal-receipt/v1` format. Label this operation **Filter result rows**. Existing `ken rehearse --cut … --overlay …` inputs contain a receipt and rows. They do not by themselves supply history.

Add a distinct **Retract source assertion** operation over the existing single-relation IR. Queries with joins require a separate extension for branch coverage on both inputs. It requires [coverage for this specific operation](rfc-10-evidence-footprints.md). Never fall back to filtering when it fails. Arbitrary predicates supplied by a host, policy changes, insertions and cross-provider edits are outside the initial portable profile.

## 2. Resolve the scenario against an immutable cut (PR02)

The proposed `ken.assertion-overlay/v1` payload has a nonempty `scenarioId`, `baseCutDigest`, `provider`, `namespace`, `relation`, `scopeDigest` and a nonempty `targets` array. Each target contains `factId`, `run` and `seq`. Encode the unsigned 64-bit sequence as canonical decimal text without leading zeros except for zero. Order by UTF-8 fact ID, UTF-8 run and numeric sequence. Reject duplicate native IDs, unknown fields and unsupported versions. All targets belong to one pinned Parley-vous relation and cut. Targets form a set applied simultaneously.

1. Authorize the operation and evidence scope before disclosing whether any target exists. Check the identities and structure of the base manifest, cut, profiles, [catalog sidecar](rfc-11-wesley-joins.md), typed query and baseline receipt. Keep expected outputs separate. Bind the request to these exact inputs. An overlay cannot extend authority.
2. Derive the operation footprint including eligibility history, retraction edges, alternative winners and all inputs that can affect the new query result. Reuse the admission checks on the resulting execution. An omitted predecessor, an unverifiable complete range or a missing ranking candidate prevents source replay. A label saying “superseded” cannot reconstruct a payload.
3. For the initial implementation, require the complete verified source prefix for the relevant relation and scope. Replay the baseline with expected values withheld, then have the independent comparator check its receipt before any branch execution. Check every target against the validated records. Reject a wrong fact, wrong cut, nonexistent target in a proven complete range, retraction of a retraction, or target already retracted. Return only disclosure-safe reasons to the recipient.
4. Factor the Parley-vous resolver in `crates/ken-history/src/resolve.rs` so the branch unions the hypothetical targets with the validated native retracted-ID set before selecting winners. Keep native assertions untouched. Preserve the distinction between native and hypothetical exclusions in the branch trace. Use the existing maximum of `(observed_at, effective_at, run, seq)` among eligible assertions and tombstones.
5. Retain resolution evidence for each fact. A winning tombstone yields `Tombstoned`, no eligible assertion yields `Empty`, and an assertion winner yields `Asserted`. Retracting a winning tombstone can restore the previous eligible assertion. A previously retracted predecessor stays ineligible.

A counterfactual gets a separate **scenario identity**. Never write a hypothetical event to the recorded source or present a scenario as a later provider cut. The initial profile always branches from an observed baseline. A recipient can revise the target set against that baseline. Nested overlays and arbitrary ancestry traversal are deferred.

## 3. Recompute and compare (PR03)

Build a branch-local provider over the newly resolved rows. Run the entire admitted logical plan with `ken_exec::execute_with_budget`, including filters, grouping, projection, sort and limit in IR order. Recompute lineage, group membership and ranking. Check cancellation and resource bounds during history replay, execution and explanation. Neither a preview nor a partial result can satisfy the request.

If a query ranks two groups by descending sum and returns one, a correction dropping the leader from 15 to 10 promotes a runner-up at 12. Rehearsing only the original output would lose the winning group. An empty grouped relation has no groups. An ungrouped count over zero qualifying rows is zero, while an ungrouped sum over those rows is null.

For compatible derivations use `ken-delta` on the resolved grains with both sides' predicates. Reconcile signed exact additive contributions. For a mean, compare sums and non-null counts and compute both means. For a rank boundary, report entrants and departures. Preserve evidence-only changes even when the displayed value stays constant. Unsupported attribution leaves the two independently valid results available with an explicit decomposition failure. A cross-policy comparison requires a separate mapping and authorization. No override flag grants disclosure rights.

### Receipt identity

Use the repository's G0 canonical framing, with each new version string as its digest domain and no self-digest in its payload. Compute a `ken.scenario/v1` identity over the base cut, overlay and resolution-profile digests. Keep it typed separately from provider cut IDs. Bind the hypothetical result to this scenario in a new receipt. Do not mint an ordinary observed derivation for the hypothetical rows.

The proposed `ken.branch-receipt/v1` is private by default. It commits to the following required fields.

| Group | Bound values |
|---|---|
| Kind | `version`, `isCounterfactual = true`, `scenarioId`, `scenarioDigest`, `overlayDigest` |
| Parent | `parentArtifactDigest`, `baseCutDigest`, `baselineDerivationDigest`, `baselineResultDigest` |
| Semantics | `queryIrDigest`, `catalogDigest`, `evidenceCatalogDigest`, `numericProfileDigest`, `executionProfile`, `resolutionProfileDigest`, `scopeDigest` |
| Evidence | `footprintDigest`, `coverageDecisionDigest`, `resolutionTraceDigest`, `lineageDigest` |
| Outcome | `resultDigest`, `deltaStatus`, `deltaDigest` (null exactly when no explanation was produced) |

Bind the [RFC 10](rfc-10-evidence-footprints.md) `ken.evidence-footprint/v1` and `ken.coverage-decision/v1` for the scenario. Resolve these against `ken.coverage-manifest/v1` for the inputs before computing the receipt. Keep the new child manifest out of these inputs. Use the existing canonical result encoder, which includes per-row evidence references. Compute branch trace and lineage commitments under `ken.branch-trace/v1` and `ken.branch-lineage/v1` respectively. The trace orders facts by UTF-8 fact ID with disposition, winner, considered candidates in precedence order and separate sorted native and hypothetical exclusion lists. Lineage pairs each output ordinal with its sorted unique native references. Bind the explanation to both outcomes and the explanation version, excluding the branch receipt's own digest. Exclude invocation metadata, timing, physical plan, viewer build and release decision. A branch receipt is a claim until independently checked.

## 4. One payload in two carriers (PR04–PR05)

In the supplied `crates/ken-bundle/src/bundle.rs`, v1 sets `offline_complete` from an empty list of external references. The relocation test in `tests/g6a_bundle.rs` checks equality after reloading. Keep those transport guarantees. V2 adds operation-specific replay checks.

The proposed `ken.investigation-bundle/v2` manifest commits to a sorted list of entries with logical role, safe relative path, byte length, digest and availability. Require a role map with unambiguous references to query, base catalog, evidence catalog, profiles, coverage manifest, pinned inputs and expected commitments. A branch adds overlay, parent identity, baseline replay material and branch receipt. Reject duplicate roles for singleton entries, invalid paths, undeclared bytes, missing declared local entries, cycles and resource overruns. Distinguish an intentionally external dependency from corrupt embedded content. External references confer no permission to fetch.

Define `artifactDigest` as the domain-framed digest of the canonical v2 manifest excluding its own digest. A child references the completed parent. For a self-contained child, carry the parent manifest and all dependency bytes needed for the promised replay, with shared blobs stored once. A parent digest alone supports a reference, not a replay claim. For aggregate-only publication, recompute over a newly approved public cut. Omit the private parent ID, raw history and private branch receipt from that distribution. Preserve the mapping inside the publisher. Only replay of the public derivation is available.

The proposed `.ken` carrier contains the manifest and exact entry bytes. HTML embeds those same carrier bytes in a single bounded, base64-encoded inert data element. The shell, scripts and WASM have a separate distribution identity. A trusted extractor must read the container as data, reject duplicate or ambiguous payloads and enforce limits before decoding or allocation. Never run scripts or WASM from an imported comparison file.

A verifier under the recipient's control repeats admission and replay with its own compatible engine. Give the evaluator only verified inputs, query, profiles and authorized overlay. Withhold expected output rows, lineage and explanations until comparison. Recompute both baseline and branch from source, then compare all applicable commitments. A new question gets a new footprint, decision and result. A working original replay confers no blanket permission. Evaluate current access under the recipient’s own trust policy. Separately check a historical coverage decision under its pinned trust snapshot if that snapshot is authorized and available. A fresh decision may have a different digest. Without the historical snapshot, report only the checks actually completed and withhold a historical verification claim.

## 5. Reader behavior and publication (PR06–PR08)

The full browser target runs the same Rust resolution, planning, arithmetic, execution and delta semantics in a bounded WASM worker over an in-memory provider. Match the snapshot’s `bunny.exact/v1` and `ken.binary64.finite/v1` by identifier and digest. Pass canonical bytes across the host boundary. Keep exact numbers out of JavaScript arithmetic. Reject an unavailable engine or profile explicitly. Report separate facts for transport integrity, evidence coverage per request, replay match, independent source authentication and scenario status.

For example, a limited reader can show “Published total 15 · replayed from resolved inputs” alongside “Source retraction unavailable · history required.” Use accessible text and keyboard controls. Keep restricted identities, hidden counts and private diagnostics out of the message. An approved scenario stays visibly hypothetical in the title, results, comparison and export.

When a reader submits new SQL, use the same bounded parser, typed IR and admission checks as native KEN. Changing just the date bound creates a new request. Preserve the original file and keep new answers private until separately released. For drop-to-compare, extract and verify each input independently, then derive a fresh two-subject footprint. A pair of matching digests can identify the same object. Only verified compatible inputs qualify for attribution. An explicitly mapped policy comparison retains separate policy identities.

Treat the entire child, including inherited evidence, explanations, stable references, payload and rendered shell, as a **new release** under [RFC 12](rfc-12-disclosure.md). Only an authorized publisher with an atomic `Allow` may issue a governed release. The private `ken.release-decision/v1` binds the final staged file bytes and inventory under `ken.release-policy/v1`. Keep it detached to avoid self-reference. Review and Deny block publication. A private offline experiment does not constitute publisher approval. A recipient can copy every byte already delivered, so the original release must account for local computations before delivery.

The offline reader keeps `connect-src 'none'`. Pin the approved scripts and styles and permit only the [WASM compilation capability](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src) required by the worker. Test the worker creation policy and WASM startup in the supported browsers. With scripting disabled, the approved static summary remains readable and the interface shows that replay has not run.

A separately launched, trusted connected reader imports data only and uses locally authorized provider access. Browser policy changes after parsing cannot relax the original document's [CSP meta policy](https://www.w3.org/TR/CSP3/#meta-element). A newer source cut creates a separate comparison. It never replaces the pinned one.

## Acceptance families

| ID | Required observation |
|---|---|
| PR01 | Filtering the grouped result drops g1. The same target under source replay restores 10. Neither operation substitutes for the other. |
| PR02 | Retracting a tombstone restores an eligible predecessor. A fully retracted history stays empty. Withhold the earlier payload and replay stops before execution. |
| PR03 | Recompute the 15, 12, 10 rank example and the E19 unchanged-value fixture. The leader changes in the first and only evidence changes in the second. Preserve baseline bytes. |
| PR04 | Recover identical carrier bytes from HTML. Reject duplicate payloads, unsafe paths and oversized entries. Missing parent material prevents an offline parent replay. |
| PR05 | A well-formed bundle with a wrong expected total or lineage fails independent comparison. Instrument the evaluator to prove expected outputs were inaccessible. |
| PR06 | Run native → offline WASM → native with both supported numeric profiles. Compare canonical outputs, lineage, branch commitments and deterministic errors. Include a tagged integer above 2⁵³, a reduced rational, negative zero, nonfinite rejection and budget exhaustion. Record build IDs, peak memory and elapsed times separately. |
| PR07 | A child exposing a protected contribution fails publication even after successful replay. No rejected bytes or identifying diagnostics leave the trusted publisher. |
| PR08 | Open offline without network access. Import into a trusted reader without executing the supplied shell. A source advance leaves the original identity unchanged. |
