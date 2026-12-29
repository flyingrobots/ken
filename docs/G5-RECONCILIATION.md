# G5 Frozen-Cut Reconciliation Report (`gh-profile`)

Status: **recorded for `gh-profile-cut-2026-01-03` (synthetic frozen fixture cut; no live database parity claimed)**

## Provenance

| Field | Value |
| --- | --- |
| Candidate commit | `15b1cbae1b84dd120f8551e3ade34d9756ea7ac29370f351bc48ad94d30ea29d` |
| Catalog | `fixtures/gh-profile/catalog_v2.json` (`wesley-data-catalog/v2`) |
| Frozen cut | `fixtures/gh-profile/frozen_cut.json` (`gh-profile-cut-2026-01-03`) |
| Cut digest (`ken.frozen-cut/v1`) | `d4165f6ab08220515b00b03256015d8e68fae1bbba75fec3b9984efb09083087` |
| Captured expected outputs | `fixtures/gh-profile/parity_expected.json` |
| Oracle | `sqlite3` `3.51.0 2025-06-12 13:14:41` (`-json :memory:`) |
| Live database used | `false` |
| Skipped oracle checks | `0` |

## Commands Executed

```sh
cargo test -p ken-fuzz --test g5a_gh_profile_parity -- --nocapture
cargo test -p ken-fuzz --test f2a_differential
cargo test -p ken-fuzz --test f2b_shrink
```

Observed results:

| Command | Exit | Result |
| --- | --- | --- |
| `cargo test -p ken-fuzz --test g5a_gh_profile_parity -- --nocapture` | `0` | `1 passed; 0 failed; 0 ignored` |
| `cargo test -p ken-fuzz --test f2a_differential` | `0` | `2 passed; 0 failed; 0 ignored` |
| `cargo test -p ken-fuzz --test f2b_shrink` | `0` | `2 passed; 0 failed; 0 ignored` |

## Per-Query Reconciliation

| Query | Row Count | Expected `resultDigest` | Actual `resultDigest` | `derivationDigest` | First Difference | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `repo_rollup` (`SUM(commits)`, `SUM(views)`, `SUM(clones)`, `COUNT(*)` by `repo`) | `4` | `03fca5afdd00bddd6ab877816ed885a4df750d4e1d3be88198dadc73807baf11` | `03fca5afdd00bddd6ab877816ed885a4df750d4e1d3be88198dadc73807baf11` | `f81bfadc2998c41832b1ae2a00bb9c108e74adeb266be84f7c3651527cd143f1` | none | exact parity |
| `high_traffic` (`WHERE views >= 100 ORDER BY views DESC, repo ASC LIMIT 5`) | `4` | `f9d9c9f5ebd66ceb69693602b7240744cf79fdfaf8b998688e809d0658c23c74` | `f9d9c9f5ebd66ceb69693602b7240744cf79fdfaf8b998688e809d0658c23c74` | `8d8933391eceb3502f2776564bb319451932043438c6fa705d15788774d0acfe` | none | exact parity |
| `clone_to_view_ratio` (Gold sufficient-statistic `SUM(clones) / SUM(views)` over non-null cohorts) | `1` | `140/620` (`7/31`) | `7/31` | n/a (`eval_gold_ratio` exact rational) | none | exact parity |

## Unavailable, Non-Additive, and Out-of-Scope Totals

| Metric / Dataset | Status | Reason |
| --- | --- | --- |
| Live `gh-profile` SQLite database | unavailable | Only the frozen fixture cut (`fixtures/gh-profile/frozen_cut.json`) is in scope; live databases are intentionally excluded so parity never compares against a moving source. |
| `SUM(unique_visitors)` / `SUM(unique_cloners)` across days | refused (`E042`) | Declared `NON_ADDITIVE` in `fixtures/gh-profile/catalog_v2.json`; summing across collapsed `day` dimensions is forbidden. |
| Exact arithmetic outside IEEE-754 / `i64` range | independent fixture parity | Covered by `ken-fuzz::differential::verify_exact_outside_sqlite_range` (`E13`, `i64::MAX + 100`, `E14`), not by SQLite. |
| Second historical provider (Git-Warp / Echo) | out of scope | Deferred beyond G5. |

## Evidence References

- `fixtures/gh-profile/catalog_v2.json`
- `fixtures/gh-profile/frozen_cut.json`
- `fixtures/gh-profile/parity_expected.json`
- `crates/ken-fuzz/tests/g5a_gh_profile_parity.rs`
- `crates/ken-fuzz/src/differential.rs`
- `crates/ken-fuzz/src/shrink.rs`
