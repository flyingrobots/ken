---
title: "KEN — Build Order and Superpower Unlocks"
summary: "Dependency DAG, workstream deliverables, acceptance gates, and release policy for KEN."
type: reference
created: 2026-12-25T05:15:43-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# KEN — build order and superpower unlocks

Status: proposed replacement for baseline roadmap. No implementation status inferred. Each row is a workstream ticket, split into repository-native issues after API audit. Dependencies are acceptance dependencies; speculative work may occur in isolation but cannot claim an unlock early.

```mermaid
flowchart TD
 G0["G0: Ratify amendments and audit repository APIs"]
 G1["G1: Implement canonical primitives and independent vectors"]
 G2A["G2A: Implement required Bunny profiles"]
 G2B["G2B: Implement committed Parley-vous cuts"]
 G2C["G2C: Compile KEN catalog and gh-profile overlay"]
 F1["F1: Generate adversarial catalog fixtures"]
 G3["G3: Implement semantic query compiler"]
 G4["G4: Implement linear reference executor"]
 F2["F2: Run independent differential and shrinking harness"]
 G5["G5: Reconcile gh-profile on frozen cut"]
 X["X: Implement EXPLAIN DELTA"]
 C["C: Verify structured claims and conservation"]
 G6["G6: Ship authorized workbench and portable bundles"]
 PUB["PUB: Compile executable publications"]
 P0["P0: Verify sidecar acceleration"]
 P1["P1: Implement bounded columnar and WASM target"]
 H1["H1: Implement Git-Warp provider"]
 H2["H2: Implement Echo provider"]
 INC["INC: Implement incremental circuits"]
 BLADE["BLADE: Rehearse analytical contract changes"]
 FORK["FORK: Compare counterfactual worldlines"]
 HOLMES["HOLMES: Integrate structured investigations"]
 GPU["GPU: Research GPU scrubbing"]
 AMBYTE["AMBYTE: Evaluate bounded Ambyte lowering"]
 ZK["ZK: Research authenticated completeness and ZK"]
 G0 --> G1
 G1 --> G2A
 G1 --> G2B
 G1 --> G2C
 G2C --> F1
 G2A --> G3
 G2C --> G3
 F1 --> G3
 G3 --> G4
 G2B --> G4
 G4 --> F2
 F1 --> F2
 F2 --> G5
 G5 --> X
 G4 --> C
 F2 --> C
 G5 --> G6
 X --> G6
 G6 --> PUB
 G5 --> P0
 G6 --> P1
 P0 --> P1
 G6 --> H1
 H1 --> H2
 G5 --> INC
 F2 --> INC
 G5 --> BLADE
 X --> BLADE
 H2 --> FORK
 X --> FORK
 G6 --> HOLMES
 C --> HOLMES
 P1 --> GPU
 P1 --> AMBYTE
 G4 --> ZK
```

_Figure 1. KEN gate dependency DAG from G0 through specialized and research tracks. G6 is the first product release gate and depends on G5 and X rather than future provider or proof tracks._

| ID | Deliverable | Dependencies | Acceptance | Unlock |
|---|---|---|---|---|
| G0 | Ratify amendments and audit repository APIs | None | I01–I04; schema encoding, profile and IR decisions recorded | Specification only |
| G1 | Implement canonical primitives and independent vectors | G0 | G01–G06; I03 | Rosetta bell |
| G2A | Implement required Bunny profiles | G1 | N01–N03 | Exact numerical law |
| G2B | Implement committed Parley-vous cuts | G1 | L01–L06 | Freeze history |
| G2C | Compile KEN catalog and gh-profile overlay | G1 | D01–D11; S01 | Just add schema |
| F1 | Generate adversarial catalog fixtures | G2C | F01 | Wesley Fuzz |
| G3 | Implement semantic query compiler | G2A, G2C, F1 | S02–S05; R01; Q01 | Illegal analytics fail compilation |
| G4 | Implement linear reference executor | G3, G2B | Q02–Q09; Q11; R02–R03 | Every number is a receipt |
| F2 | Run independent differential and shrinking harness | G4, F1 | F02–F03 | Portable regression cases |
| G5 | Reconcile gh-profile on frozen cut | F2 | D08; Q11; real parity evidence | Make KEN solve the case |
| X | Implement EXPLAIN DELTA | G5 | X01–X03 | Explain changed knowledge |
| C | Verify structured claims and conservation | G4, F2 | C01–C02 | Fact Court and invariant audit |
| G6 | Ship authorized workbench and portable bundles | G5, X | W01–W02; Q10 | Click the number; first release |
| PUB | Compile executable publications | G6 | W03 | Self-reproducing papers |
| P0 | Verify sidecar acceleration | G5 | Q04 including strict omitted-offset test | Faster queries |
| P1 | Implement bounded columnar and WASM target | G6, P0 | P01–P02 | Take the warehouse with you |
| H1 | Implement Git-Warp provider | G6 | R04 native frontier parity | SQL over causal history |
| H2 | Implement Echo provider | H1 | R04 native worldline parity | SQL over a universe |
| INC | Implement incremental circuits | G5, F2 | P03 | Incremental history replay |
| BLADE | Rehearse analytical contract changes | G5, X | B01 | Deploy on a Friday |
| FORK | Compare counterfactual worldlines | H2, X | B02 | Fork the conclusion |
| HOLMES | Integrate structured investigations | G6, C | B04 | INDUBITABLY |
| GPU | Research GPU scrubbing | P1 | P04 | Measured interactive history |
| AMBYTE | Evaluate bounded Ambyte lowering | P1 | P01–P02 plus native authority conformance | Bounded analytical execution |
| ZK | Research authenticated completeness and ZK | G4 | B03 | Private evidence, public verification |

_Table 1. Workstream deliverables, acceptance dependencies, and unlocked capabilities. Each row maps a gate ticket to its prerequisite gates and required acceptance family IDs._

Speculative work may proceed in isolation, but no workstream may claim its unlock until every prerequisite gate passes independent acceptance.

## Release policy

G6 is first product release; no Git-Warp, Echo, Ambyte, GPU or cryptographic proof dependency. EXPLAIN DELTA is promoted to core because it uses the existing reference executor. Fact Court and publishing may proceed separately. P0 can proceed after G5 independently of workbench. For G4 reference acceptance, Q04 is exercised in no-index mode and sidecar-specific probes remain pending until P0; never claim complete Q04 before that. G5 must rebuild SQLite from the same cut, not compare against a moving site.db. The 87,414 target is conditional on recovering the exact original evidence and aggregation definition; otherwise report unavailable or a different result, never force parity.

## Agent handoff

For each ticket record owner, frozen input versions, acceptance IDs, explicit non-goals, expected artifact and independent reviewer. Audit actual repositories and map these IDs to Taskalisk issues before execution. No issue numbers or time estimates are invented. A failing prerequisite blocks dependent acceptance. Record counterexamples as portable fixtures; never change an expected answer just to make a candidate pass.
