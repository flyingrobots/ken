---
title: "KEN"
summary: "Project manifesto describing KEN's architecture for compiled, typed, and independently verifiable analytical conclusions."
type: explanation
created: 2026-12-24T18:35:15-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# KEN

**Knowledge. Evidence. Numbers.**

An analytical computing system that treats conclusions as compiled artifacts: defined, typed, and independently verifiable.

## It’s one thing to know something; it’s quite another to show how you know it.

Data warehouses grow. Pipelines multiply. Dashboards proliferate. Agents explain. Yet the elementary questions remain expensive:

* Where did this number come from?
* Why did it change?
* Why do these two reports disagree?
* What was known when this decision was made?
* Do these measurements lawfully aggregate?
* Can someone outside this system reproduce the result?

The problem isn’t a shortage of data. It’s that the relationship between evidence, rules, and conclusions is rarely treated as a first-class artifact. We preserve the inputs. We preserve the code. We rarely preserve the derivation.

A query runs against a store that will be different tomorrow. A metric definition drifts without a complete account of its consequences. An agent produces a persuasive narrative whose supporting evidence no longer exists in recoverable form. Teams spend their time reverse-engineering what the system itself discarded.

KEN exists to make those relationships explicit and executable.

---

## Compile numbers like code.

Analytical contracts describe what measurements mean, which relationships between them are lawful, and which combinations are prohibited or left as open proof obligations. So where are the tools that operate on analytical conclusions?

Code can be type-checked, built deterministically, and stepped through in a debugger. With version control, we can identify the exact commit that breaks a build, reproduce the failure years later, and prove why it fails and under what conditions. But the moment code becomes conclusions, we cast aside the discipline and rigor that gave us those tools.

Code is an artifact. Conclusions are side effects. Why?

### What if...

Each question below maps to what KEN can run today and the exact follow-up issue where a production CLI workflow is still pending.

#### What if an unlawful aggregation failed to compile?

```sql
SELECT SUM(unique_visitors)
FROM daily_traffic
```

_Listing 1. Example SQL aggregation of daily unique visitors. A naive sum violates additivity across days even when the column is stored as an integer._

Today, `ken-compiler::typecheck_query_ir` rejects non-additive rollups over `data-query-ir/v1` before reading history (raw SQL parsing into `data-query-ir/v1` is tracked in [flyingrobots/ken#68](https://github.com/flyingrobots/ken/issues/68)) using this diagnostic format from `crates/ken-compiler/src/typecheck.rs`:

```text
E042: cannot SUM "unique_visitors" (law=NonAdditive); disallowed collapsed dimensions: ["day"]
```

_Listing 2. Actual `ERR_NON_ADDITIVE_SUM` (`E042`) diagnostic format emitted by `ken-compiler`. Non-additive rollups are rejected before reading historical evidence._

#### What if any result could be opened and inspected to show the observations, corrections, exclusions, and intermediate computations that produced it?

The library primitives exist today: `ken-history::resolve_verified_cut` retains `ResolutionEvidence` for corrections, tombstones, and retractions, `ken-exec::emit_derivation_receipt` records lineage, and `ken-workbench::inspect_lineage` serves authorized/redacted lineage views. A user-facing `ken why <result>` CLI workflow (no `cargo test` required) is tracked in [flyingrobots/ken#72](https://github.com/flyingrobots/ken/issues/72).

#### What if historical cuts bound each computation to the evidence available at the time, so earlier conclusions could be reconstructed without contamination by later information?

Today, `ken-history` (`capture_manifest`, `verify_manifest`, `compute_cut_identity`) binds cuts by digest, ignores bytes appended after the committed prefix (`E06`), and preserves relocation-invariant `cut_id` across mount paths (`E07`).

#### What if you could diff two results and attribute the change between them to specific observations, retracted evidence, a revised definition, or a shift in numerical policy?

Today, `ken explain-delta` attributes observation, evidence, and group-move changes within a contract (observed output below; cross-contract and cross-policy diff attribution is tracked in [flyingrobots/ken#69](https://github.com/flyingrobots/ken/issues/69)):

```json
{
  "allReconciled": true,
  "contributionCount": 4,
  "fromDerivationDigest": "drv-cut-a-cat-1",
  "groups": [
    {
      "afterTotal": "15",
      "beforeTotal": "30",
      "expectedDelta": "-15",
      "groupKey": "g1",
      "reconciled": true,
      "sumOfContributions": "-15"
    },
    {
      "afterTotal": "20",
      "beforeTotal": null,
      "expectedDelta": "20",
      "groupKey": "g2",
      "reconciled": true,
      "sumOfContributions": "20"
    }
  ],
  "mode": "additive_sum",
  "toDerivationDigest": "drv-cut-b-cat-1"
}
```

_Listing 3. Observed output of `ken explain-delta --from cut_a.json --to cut_b.json --query q_sum.json`. Row `r1` changed from `10` to `15` in `g1` while `r2` (`20`) moved from `g1` to `g2`; both groups reconcile exactly._

#### What if alternative policies and counterfactual histories could be explored without rewriting the original record?

Bronze testimony and committed cuts are already immutable, and non-mutating counterfactual branching/rehearsal is planned in [flyingrobots/ken#67](https://github.com/flyingrobots/ken/issues/67).

#### What if an entire investigation could travel with its evidence, contracts, computations, and verification receipts, so another party could reproduce it without access to your infrastructure?

Today, `ken-bundle` exports, verifies, extracts, relocates, and reloads offline bundles, rejecting tampered content or unsafe paths (`E24`) and flagging external references with `offline_complete: false`.

#### What if verifiable evidence accompanied every analytical claim?

Today, `ken-exec::emit_derivation_receipt` attaches canonical RFC 8785 JCS domain-framed SHA-256 receipts, `ken-numeric` binds versioned profile digests (`bunny.binary64.finite/v1` via `bunny-num` `0.8.0` and `bunny.exact/v1`), and `ken-workbench` marks capped previews `PreviewStatus::Incomplete` (`E22`).

---

## What is KEN?

> **Project status:** KEN is under active development. This manifesto describes its intended architecture and capabilities, not a claim that every capability has been implemented or independently verified.

KEN compiles an analytical conclusion into an artifact that carries its definition, its type constraints, and a derivation that can be examined without dependence on any particular engine, dashboard, or runtime. A number can answer what it measures, under which rules, against what historical evidence, and what residual obligations remain unresolved.

### Lawful questions.

Structural compatibility is not semantic compatibility. A database can tell you that two columns are integers; that doesn’t license adding them.

KEN treats the meaning of your data as part of the type system. If a calculation violates additivity, mixes incompatible units, or crosses a grain boundary it shouldn’t, it doesn’t silently render a nonsense chart. Violations are compilation failures or explicit proof obligations, not silent results.

### Immutable history.

Most analytical systems answer questions about the past using what is known today. That is not the same as answering a question using what was known at the time.

A late observation, a correction, or a revised metric definition can change the answer to a historical question. Unless the original evidence and the rules that applied to it are preserved together, reconstructing earlier conclusions becomes a separate engineering problem. KEN makes that distinction fundamental, separating knowledge into three explicit layers that never lose sight of each other:

* **Bronze** holds raw testimony: what was observed, when it arrived, and where it came from. It is never rewritten.
* **Silver** holds the facts resolved from that testimony under the applicable contracts, including corrections, retractions, tombstones, and unresolved conflicts.
* **Gold** holds the measurements, aggregations, and conclusions derived from those resolved facts.

Every computation binds to an immutable historical cut, a versioned analytical contract, and explicit numerical semantics. A number is never a dead end.

### Why? What if?

KEN makes why a number changed inspectable. Was it a new observation? A retracted batch? A revised definition or a shift in policy? Instead of starting a forensic investigation from scratch, you diff the derivations themselves.

And because the original evidence never mutates, you can branch off it. Rehearse a new business rule. Stage a counterfactual retraction. Ask what your conclusions would have been under a different assumption. Preserve what happened while you explore what could have happened.

### Portable knowledge.

A report shouldn’t lose its capacity to be verified the moment it leaves the infrastructure that produced it. With KEN, investigations are self-contained, executable artifacts that carry their own contracts, evidence, computations, and verification receipts, so anyone can reproduce them independently. Independent implementations can execute the same specification and demonstrate conformance. The meaning of a result is not permitted to depend on which engine produced it.

---

## What KEN is not.

KEN is not an oracle. Recording an observation does not make it true. Absence of evidence is not proof of absence. Correlation is not causation. Unjustified assumptions are not laundered into facts.

> **Evidence → Facts → Knowledge → Understanding**

KEN operates on the first three. It preserves evidence, resolves facts under explicit rules, and compiles knowledge into inspectable artifacts. Only you can bring understanding.

An independently verified derivation shows that a conclusion follows from a stated body of evidence under a stated set of rules. It does not establish that those premises accurately describe the world. KEN can demonstrate that the calculation is correct without pretending that the premises are true.

---

## Documentation

See the [engineering canon index](docs/README.md) for the RFC bundle (`docs/adr/`), verification ledgers (`docs/topics/verification/`), and delivery plan (`docs/topics/delivery/`).

---

KEN exists because correctness shouldn’t be optional, because reproducibility shouldn’t require heroic reconstruction, and because time spent arguing about where numbers come from is time not spent understanding what they mean.

**KEN.**

Compile. Inspect. Replay. Verify.

*If you know, you know.*
