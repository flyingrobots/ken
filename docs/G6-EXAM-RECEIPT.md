---
title: "G6 Release Exam Receipt"
summary: "Verification receipt recording PASS results for G6 release exam probes W01–W02, Q10, and E21–E24."
type: reference
created: 2026-12-29T00:36:19-08:00
updated: 2026-12-29T02:24:18-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# G6 Release Exam Receipt (`W01`–`W02`, `Q10`, `E21`–`E24`)

Status: **PASS (all applicable G6 exam probes verified)**

## Exam Coverage

Table 1 maps each G6 exam probe and requirement to the crate test suite that verifies it.

| Probe / Requirement | Crate / Test | Result |
| --- | --- | --- |
| `W01` SQL tab (autocomplete, zero-I/O diagnostics, cancellation, unavailable history, `OFFSET` rejection) | `ken-workbench` (`tests/w01_sql_tab.rs`) | pass (`6 passed; 0 failed`) |
| `W01` / `E23` Lineage inspector & `EXPLAIN DELTA` view (redacts/refuses unauthorized evidence) | `ken-workbench` (`tests/g6c_exam.rs`) | pass |
| `W02` Portable bundle relocated offline export/import/replay & unsafe-path/limit refusal | `ken-bundle` (`tests/g6a_bundle.rs`) | pass (`3 passed; 0 failed`) |
| `E21` Budget exhausted mid-query yields typed failure | `ken-workbench` (`tests/g6c_exam.rs`) & `ken-exec` (`tests/g4b_group_agg.rs`) | pass |
| `E22` Preview cap emits explicit incomplete state | `ken-workbench` (`tests/w01_sql_tab.rs`) | pass |
| `E23` Unauthorized scope, lineage, and export refuse | `ken-workbench` (`tests/w01_sql_tab.rs`, `tests/g6c_exam.rs`) | pass |
| `E24` Tampered bundle / manifest fails verification | `ken-bundle` (`tests/g6a_bundle.rs`) & `ken-workbench` (`tests/g6c_exam.rs`) | pass |
| `X01`–`X03` `EXPLAIN DELTA` contract, additive debit/credit, nonlinear reporting & `ken explain-delta` CLI | `ken-delta` (`9 passed; 0 failed`) & `ken-cli` (`1 passed; 0 failed`) | pass |

_Table 1. G6 release exam coverage across workbench, portable bundles, error budgets, authorization, and delta explanation. Every probe passed without skips._

All applicable release-gate probes passed under the commands recorded below.

## Verification Commands

Listing 1 lists the test and lint commands executed to produce this exam receipt.

```sh
cargo test -p ken-workbench -p ken-bundle -p ken-delta -p ken-cli
cargo clippy -p ken-workbench --all-targets -- -D warnings
```

_Listing 1. Cargo test and Clippy commands executed for G6 exam verification. Both commands completed cleanly with warnings denied on `ken-workbench`._

Observed results: all suites exited `0` with `0` failed and `0` ignored.
