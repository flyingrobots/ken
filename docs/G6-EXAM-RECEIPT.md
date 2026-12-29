# G6 Release Exam Receipt (`W01`–`W02`, `Q10`, `E21`–`E24`)

Status: **PASS (all applicable G6 exam probes verified)**

## Exam Coverage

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

## Verification Commands

```sh
cargo test -p ken-workbench -p ken-bundle -p ken-delta -p ken-cli
cargo clippy -p ken-workbench --all-targets -- -D warnings
```

Observed results: all suites exited `0` with `0` failed and `0` ignored.
