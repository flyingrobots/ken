---
title: "KEN evidence and publication exam"
summary: "Independent checks for the four proposed profiles, their existing regression anchors and the evidence required before rollout."
type: reference
created: 2026-12-29
updated: 2026-12-29
visibility: public
status: draft
authors: [OpenAI Codex]
---

# Evidence and publication exam

**Proposed exam. No KEN implementation result is recorded here.** The [worked examples](../../../tools/check_examples.py) exercise small models with Python and SQLite. They give reviewers expected arithmetic, populations and counterexamples. They do not implement the Rust verifier, the browser runtime or a publication service.

| Review | Where to look |
|---|---|
| Decisions and recommended sequence | [Start here](../../../START-HERE.md) |
| Work items | [Taskalisk cards](../delivery/taskalisk.md) |
| Requirements | [RFC 10](../../adr/rfc-10-evidence-footprints.md) · [RFC 11](../../adr/rfc-11-wesley-joins.md) · [RFC 12](../../adr/rfc-12-disclosure.md) · [RFC 13](../../adr/rfc-13-portable-replay.md) |

## 1. How to run the exam

The packet contains no customer data. Use synthetic or public fixtures. Preserve the G6 receipt as a record of its original scope. Run the original workspace checks from `.github/workflows/ci.yml` for each proposed implementation candidate. Add the relevant new probes below. No test name in the task drafts implies that a test already exists.

1. Pin the candidate, platform, ordered input subjects, catalogs, policy and trust snapshots, execution and numeric profiles, seed, declared budgets and expected outcomes. Establish which test cases have no authority to touch the provider or the recipient sink.
2. Build reference results independently. Enumerate small complete histories and possible completions of partial views. Use SQLite for the compatible relational subset, independent exact arithmetic for large numbers and a separate resolution model for winner selection. Never have a candidate generate its own expected answer.
3. Capture every admission, attempted provider read, normalized dependency, status, output, lineage and release event. Use counting substitutes at both trust boundaries. Zero query scans after static refusal and zero delivered bytes after a release refusal are separate assertions.
4. Compare effects and reasons as well as values. Retain a minimized reproducer, original seed and first difference on failure. Include a deliberately failing implementation or fixture to show the oracle detects it. Keep independent holdouts private until candidate freeze.
5. Mark each required probe pass, fail, blocked or unrun. Only a pass with matching candidate identity qualifies. Skips do not inherit earlier results. A run may authorize a smaller explicitly identified capability set.

A reviewer should be able to reconstruct the proof from the retained inputs. Store sensitive witnesses and detailed diagnostics under restricted audit access. The public exam index contains only authorized summaries, opaque run references approved for release and the capability verdict.

## 2. Acceptance matrix

The keys on the right are local work items. Each family also has an acceptance row in its owning RFC.

### Query coverage

| Probe | Independent check and expected observation | Cards |
|---|---|---|
| EF01 | Inspect six plan shapes by hand. Retain unprojected predicate and tie fields. Changing a parameter changes the request identity. Canonical record vectors: [`vectors/evidence_v1.json`](../../../vectors/evidence_v1.json), [`vectors/verify_evidence_vectors.ts`](../../../vectors/verify_evidence_vectors.ts), [`ken_f01_contract.rs`](../../../crates/ken-compiler/tests/ken_f01_contract.rs). Six v1 operator fixtures and static footprint contract: [`fixtures/footprint/`](../../../fixtures/footprint/) (`ef01_01_scan.json`–`ef01_06_limit.json`), [`ken_f02_contract.rs`](../../../crates/ken-compiler/tests/ken_f02_contract.rs). | F01–F02 |
| EF02 | Enumerate completions of the two-day KEN slice. Both show 330 locally. The wider populations give 330 and 400, so uncertified coverage cannot support the wider claim. Typed population constraint normalization fixtures: [`fixtures/footprint/ef02_ef03_domain_cases.json`](../../../fixtures/footprint/ef02_ef03_domain_cases.json), [`ken_f03_contract.rs`](../../../crates/ken-compiler/tests/ken_f03_contract.rs). Authoritative inventory reconstruction fixture: [`fixtures/gh-profile/f04_authoritative_inventory.json`](../../../fixtures/gh-profile/f04_authoritative_inventory.json), [`ken_f04_contract.rs`](../../../crates/ken-history/tests/ken_f04_contract.rs). Population containment solver fixtures: [`fixtures/footprint/ef02_ef03_containment_cases.json`](../../../fixtures/footprint/ef02_ef03_containment_cases.json), [`ken_f06_contract.rs`](../../../crates/ken-compiler/tests/ken_f06_contract.rs). | F03–F04, F06, Z01 |
| EF03 | Partition a small calendar independently. Close adjacent slices, count duplicate overlap once and reject conflict. A hole blocks admission. Typed domain algebra, boundary inclusion, mixed-temporal-basis, and safe widening fixtures: [`fixtures/footprint/ef02_ef03_domain_cases.json`](../../../fixtures/footprint/ef02_ef03_domain_cases.json), [`ken_f03_contract.rs`](../../../crates/ken-compiler/tests/ken_f03_contract.rs). Multi-segment containment, overlap deduplication, conflict refusal, and five-day bitmap fixtures: [`fixtures/footprint/ef02_ef03_containment_cases.json`](../../../fixtures/footprint/ef02_ef03_containment_cases.json), [`ken_f06_contract.rs`](../../../crates/ken-compiler/tests/ken_f06_contract.rs). | F03, F06 |
| EF04 | Change each witness binding independently, including namespace, issuer scope and validity horizon. A nonempty digest never fills a missing proof. Canonical record vectors: [`vectors/evidence_v1.json`](../../../vectors/evidence_v1.json), [`vectors/verify_evidence_vectors.ts`](../../../vectors/verify_evidence_vectors.ts), [`ken_f01_contract.rs`](../../../crates/ken-compiler/tests/ken_f01_contract.rs). Authoritative Parley-vous reconstruction fixture: [`fixtures/gh-profile/f04_authoritative_inventory.json`](../../../fixtures/gh-profile/f04_authoritative_inventory.json), [`ken_f04_contract.rs`](../../../crates/ken-history/tests/ken_f04_contract.rs). Trust snapshot & mutation matrix fixtures: [`fixtures/evidence/ef04_trust_snapshot_v1.json`](../../../fixtures/evidence/ef04_trust_snapshot_v1.json), [`fixtures/evidence/ef04_witness_mutation_matrix.json`](../../../fixtures/evidence/ef04_witness_mutation_matrix.json), [`ken_f05_contract.rs`](../../../crates/ken-compiler/tests/ken_f05_contract.rs). | F01, F04–F05 |
| EF05 | Evaluate 10 successes among 12 trials by exact division. Reject the mean of means, 7/10. Vary evidence references under identical output values. Values-only exact sufficient-statistics rewrite and typed observation comparator fixtures: [`fixtures/evidence/ef05_sufficient_statistics_cases.json`](../../../fixtures/evidence/ef05_sufficient_statistics_cases.json), [`ken_f09_contract.rs`](../../../crates/ken-exec/tests/ken_f09_contract.rs). | F09 |
| EF06 | Hide the runner-up and change the leader. A preview cannot justify first place. A non-total order cannot certify ambiguous lineage. | F10, T03 |
| EF07 | With only complete Silver rows, distinguish the admitted value from an unanswerable explanation, comparison or historical branch. Operation matrix, equal-totals/different-lineage, source-role permutation/omission, and value-token isolation fixtures: [`fixtures/evidence/ef07_operation_matrix.json`](../../../fixtures/evidence/ef07_operation_matrix.json), [`ken_f08_contract.rs`](../../../crates/ken-workbench/tests/ken_f08_contract.rs). | F08, T10, Z01 |
| EF08 | Bind a new cut after admission. Verify the checked dispatcher refuses. Static denial reads zero source rows. Cancellation produces no success receipt. Checked admission, dispatch mutation, cancellation, and budget fixtures: [`fixtures/evidence/ef08_ef10_checked_dispatch_cases.json`](../../../fixtures/evidence/ef08_ef10_checked_dispatch_cases.json), [`ken_f07_contract.rs`](../../../crates/ken-exec/tests/ken_f07_contract.rs). | F07 |
| EF09 | Enumerate small-world pairs and compare every admitted observation to the full reference. Assert every observed logical dependency lies in the footprint. | F10 |
| EF10 | Give the same complete answer to two proposed audiences with different grants. Only the entitled one may receive a file. Checked execution audience grant and redacted diagnostic fixtures: [`fixtures/evidence/ef08_ef10_checked_dispatch_cases.json`](../../../fixtures/evidence/ef08_ef10_checked_dispatch_cases.json), [`ken_f07_contract.rs`](../../../crates/ken-exec/tests/ken_f07_contract.rs). | F07, U01, U13, Z03 |

### Contracts and joins

| Probe | Independent check and expected observation | Cards |
|---|---|---|
| J01 | Mutate one role. The v2 digest remains stable and the companion changes. Reject a stale pair. Fixtures: `vectors/evidence_catalog_v1_customer_order_base.json`, `vectors/evidence_catalog_v1_customer_order_companion.json`, `vectors/evidence_catalog_v1_valid.json` (`crates/ken-catalog/tests/ken_m01_contract.rs`). | M01 |
| J02 | Compare a manual companion with Wesley transport and KEN normalization, including a composite key and missing annotation. Pinned producer `wesley-ir@0.4.0` (IR `1.2.0`) fixtures: [`vectors/wesley_m02_customer_order.ir.json`](../../../vectors/wesley_m02_customer_order.ir.json), [`vectors/wesley_m02_customer_order.semantic-ir.json`](../../../vectors/wesley_m02_customer_order.semantic-ir.json), [`vectors/wesley_m03_shared_cases.json`](../../../vectors/wesley_m03_shared_cases.json), paired with [`vectors/evidence_catalog_v1_customer_order_base.json`](../../../vectors/evidence_catalog_v1_customer_order_base.json) and [`vectors/evidence_catalog_v1_customer_order_companion.json`](../../../vectors/evidence_catalog_v1_customer_order_companion.json) ([`ken_m03_contract.rs`](../../../crates/ken-catalog/tests/ken_m03_contract.rs)). | M02–M03 |
| J03 | V1 refuses a join. A wrong tenant, reversed key or incompatible type cannot reach a provider. V01 versioned IR fixtures: [`vectors/query_ir_v1_regression.json`](../../../vectors/query_ir_v1_regression.json), [`vectors/query_ir_v2_purchase_join.json`](../../../vectors/query_ir_v2_purchase_join.json), [`vectors/query_ir_v2_purchase_join_post_filter.json`](../../../vectors/query_ir_v2_purchase_join_post_filter.json) ([`ken_v01_contract.rs`](../../../crates/ken-compiler/tests/ken_v01_contract.rs)). V02 static relationship type-checking and zero-scan admission fixtures: [`fixtures/joins/j03_multitenant_catalog_base_v2.json`](../../../fixtures/joins/j03_multitenant_catalog_base_v2.json), [`fixtures/joins/j03_multitenant_catalog_companion_v1.json`](../../../fixtures/joins/j03_multitenant_catalog_companion_v1.json), [`fixtures/joins/j03_relationship_typecheck_cases.json`](../../../fixtures/joins/j03_relationship_typecheck_cases.json) ([`ken_v02_contract.rs`](../../../crates/ken-compiler/tests/ken_v02_contract.rs)). | V01–V02 |
| J04 | Produce the distinct demanded keys independently. Missing B is a coverage gap, even if the returned output never mentions B. A skewed cut rejects. V03 aligned match coverage, witness matrix, and authorized producer fixtures: [`fixtures/joins/j04_aligned_match_coverage_cases.json`](../../../fixtures/joins/j04_aligned_match_coverage_cases.json), paired with [`vectors/evidence_catalog_v1_customer_order_base.json`](../../../vectors/evidence_catalog_v1_customer_order_base.json) and [`vectors/evidence_catalog_v1_customer_order_companion.json`](../../../vectors/evidence_catalog_v1_customer_order_companion.json) ([`ken_v03_contract.rs`](../../../crates/ken-compiler/tests/ken_v03_contract.rs)). | V03 |
| J05 | With customers A, B, C, two A orders and one null buyer, the inner sum is 300 and the left sum 600. A duplicate A target fails. | V04, V06 |
| J06 | Reverse anti yields B and C. A null buyer yields order 3 under forward anti. An unavailable buyer cannot be substituted for null. V05 anti-join evaluator, direction-by-multiplicity table, and negative-evidence fixtures: [`fixtures/joins/j06_anti_join_absence_cases.json`](../../../fixtures/joins/j06_anti_join_absence_cases.json), paired with [`vectors/evidence_catalog_v1_customer_order_base.json`](../../../vectors/evidence_catalog_v1_customer_order_base.json) and [`vectors/evidence_catalog_v1_customer_order_companion.json`](../../../vectors/evidence_catalog_v1_customer_order_companion.json) ([`ken_v05_contract.rs`](../../../crates/ken-exec/tests/ken_v05_contract.rs)). | V05 |
| J07 | Restore buyer B on order 2. Reverse anti now yields C. The monetary total stays 600. Refuse an unauthorized association even after projection. | V07–V08 |
| J08 | Compare bags, match flags and evidence to an independent nested loop for all 36 fixture permutations. Cancellation and a one-key budget overrun both withhold success. | V09 |

### Publisher

| Probe | Independent check and expected observation | Cards |
|---|---|---|
| DC01 | A missing grant denies. An unknown classification requires review. A known prohibition prevails over uncertainty. Fixtures: [`fixtures/publisher/dc01_release_policy_v1.json`](../../../fixtures/publisher/dc01_release_policy_v1.json), [`fixtures/publisher/dc01_grant_matrix.json`](../../../fixtures/publisher/dc01_grant_matrix.json), [`crates/ken-bundle/tests/ken_u01_contract.rs`](../../../crates/ken-bundle/tests/ken_u01_contract.rs). | U01 |
| DC02 | Change private IDs while fixing approved public inputs. Compare deterministic public payloads. Test markers in every surface, including the HTML fallback and unused files. Paired projected-claim, fresh-cut replay, and parent-link boundary fixtures (`U06`): [`fixtures/publisher/dc02_projected_claim_cases.json`](../../../fixtures/publisher/dc02_projected_claim_cases.json), [`crates/ken-bundle/tests/ken_u06_contract.rs`](../../../crates/ken-bundle/tests/ken_u06_contract.rs). | U06–U07 |
| DC03 | Link two allowed projections using a shared token, then by a specified auxiliary association. Authorization for either input alone is insufficient. Fixtures: [`fixtures/publisher/dc03_catalog_base_v2.json`](../../../fixtures/publisher/dc03_catalog_base_v2.json), [`fixtures/publisher/dc03_evidence_companion_v1.json`](../../../fixtures/publisher/dc03_evidence_companion_v1.json), [`fixtures/publisher/dc03_release_policy_v1.json`](../../../fixtures/publisher/dc03_release_policy_v1.json), [`fixtures/publisher/dc03_predicate_dependency_graph.json`](../../../fixtures/publisher/dc03_predicate_dependency_graph.json), [`crates/ken-bundle/tests/ken_u02_contract.rs`](../../../crates/ken-bundle/tests/ken_u02_contract.rs). | U02, V08 |
| DC04 | Five records for one subject count once. Check both bounds. Two apparently acceptable sums of 100 over ten and five units force five zeros. Unit-resolution fixtures and contract (`U03`): [`fixtures/publisher/dc04_unit_resolution_cases.json`](../../../fixtures/publisher/dc04_unit_resolution_cases.json), [`crates/ken-bundle/tests/ken_u03_contract.rs`](../../../crates/ken-bundle/tests/ken_u03_contract.rs). Residual membership-class fixtures and contract (`U04`): [`fixtures/publisher/dc04_residual_class_cases.json`](../../../fixtures/publisher/dc04_residual_class_cases.json), [`crates/ken-bundle/tests/ken_u04_contract.rs`](../../../crates/ken-bundle/tests/ken_u04_contract.rs). | U03–U04 |
| DC05 | Enumerate all six orders of A, B, C and a single combined release. Block the third and the combined carrier. Repeat with an individual payroll subtraction. | U08, T14 |
| DC06 | Record A. Race B and C over overlapping audiences using distinct store connections. At most one delivers. Changing aliases or policy version preserves relevant history. Overlap-index and prior-history snapshot fixtures and contract (`U05`): [`fixtures/publisher/dc06_overlap_history_cases.json`](../../../fixtures/publisher/dc06_overlap_history_cases.json), [`crates/ken-bundle/tests/ken_u05_contract.rs`](../../../crates/ken-bundle/tests/ken_u05_contract.rs). | U05, U09, U11 |
| DC07 | Stop before commit, after commit and partway through delivery. Check pending delivery, persistent accounting and changed-byte refusal after restart. | U09–U10, U12 |
| DC08 | Compare unauthorized responses across protected facts, adapters and logs. No recipient-visible counts, hidden keys, private causes or prohibited file bytes. | U13, Z03 |

### Replay

| Probe | Independent check and expected observation | Cards |
|---|---|---|
| PR01 | Filtering g1 drops that group. Withdrawing the winning observation restores 10. Make the two actions distinguishable by keyboard. Fixture: [`vectors/assertion_overlay_v1.json`](../../../vectors/assertion_overlay_v1.json). | T01, T10 |
| PR02 | Restore the prior winner under a tombstone. Omit the predecessor and require evidence. A fully retracted fact stays absent. Fixture and contract: [`fixtures/replay/pr02_scenario_resolution.json`](../../../fixtures/replay/pr02_scenario_resolution.json), [`ken_t02_contract.rs`](../../../crates/ken-history/tests/ken_t02_contract.rs). | T02 |
| PR03 | Recompute ranking from scratch. The leader drops from 15 to 10 and a group at 12 takes first. E19 changes evidence at 150 with zero numeric change. | T03–T04, Z02 |
| PR04 | Move both carriers and delete their original directory. Recover identical embedded bytes. A missing parent dependency prevents replay. Versioned v1 compatibility and bounded v2 `.ken` carrier fixtures (`T05`): [`fixtures/replay/pr04_v1_compat_manifest.json`](../../../fixtures/replay/pr04_v1_compat_manifest.json), [`fixtures/replay/pr04_v2_baseline_bundle.json`](../../../fixtures/replay/pr04_v2_baseline_bundle.json), [`fixtures/replay/pr04_v2_branch_bundle.json`](../../../fixtures/replay/pr04_v2_branch_bundle.json), [`ken_t05_contract.rs`](../../../crates/ken-bundle/tests/ken_t05_contract.rs). Bounded HTML carrier profile (`ken.html-carrier/v1`), independent golden shell/distribution vectors, and malformed/differential refusal corpus (`T06`): [`fixtures/replay/pr04_html_carrier_golden.json`](../../../fixtures/replay/pr04_html_carrier_golden.json), [`fixtures/replay/pr04_html_malformed_corpus.json`](../../../fixtures/replay/pr04_html_malformed_corpus.json), [`ken_t06_contract.rs`](../../../crates/ken-bundle/tests/ken_t06_contract.rs). | T05–T06, T11 |
| PR05 | Trace the evaluator's input roles. Withhold expected outputs until comparison. A structurally sound incorrect result or lineage must fail. | T09, Z02 |
| PR06 | Run native → clean offline browser → native. Test both numeric profiles, exact 9007199254740993, rational 5/6, negative zero, nonfinite rejection and work limits. | T07–T08, T12 |
| PR07 | Compare parent and child publication separately. A replayable but disallowed child yields zero bytes. A projected summary uses fresh evidence. | T14 |
| PR08 | Confirm zero network requests while reading a local attachment. Use a separately trusted reader for a source advance and preserve the original artifact. | T13, Z02 |

## 3. Stop conditions and evidence

Record independent verdicts for transport, coverage, answer, explanation, source authentication, authorization and publication. Do not require equality of elapsed time, process IDs or physical plans. Compare canonical commitments for equal semantic subjects. A summary using a newly published cut can agree on a value without matching a private source receipt.

| Capability | Minimum evidence to enable it | Stop or rollback |
|---|---|---|
| Evidence-backed execution | Approved A01–A02, EF01–EF09 and J01 under the selected contract | Disable the evidence profile. Keep legacy paths at their previous scope. |
| Structural interchange | J02 on a pinned producer/consumer pair | Use only an approved manual pair or pause protected work. |
| Private offline source replay | A04 and PR01–PR06 with full applicable coverage checks | Disable the failing target. Never replace source replay with row filtering. |
| Managed delivery | A03, EF10, DC01–DC08 and the applicable carrier checks, including PR07 for a child | Stop handoff. Keep previously committed exposures. |
| Joined execution | J01–J06 plus the J08 operator and resource oracle | Leave v1 closed to JOIN. Refuse unqualified membership claims. |
| Joined scenario and export | J07 and full J08, plus the relevant replay and delivery gates | Disable the extension independently of single-relation scenarios. |
| Connected reader | PR08 with local authorization and offline isolation | Disable connection. Preserve pinned content. |

The release owner retains a mapping from each enabled capability to the exact evidence set. Z03 rehearses the rollback rules on a staging build. This packet does not authorize production publication.
