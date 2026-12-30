//! Bounded, cooperatively cancellable, wildcard-first case-sensitive SQL `LIKE` matcher
//! for v2 anti-join expressions (`RFC-11` §J08).
//!
//! Guarantees:
//! - `%` is always parsed as a wildcard before literal character equality (`'%abc' LIKE '%c'`
//!   matches just like `'abc' LIKE '%c'`).
//! - Splits patterns on `%` into prefix, suffix, and greedy earliest-match middle segments.
//!   Pure literal middle segments match in strict `O(|text| + |pattern|)` time via KMP, and
//!   `_`-containing middle segments anchor via KMP on their longest literal run.
//! - Every inner comparison step charges `comparisons_used` against `max_comparisons` and
//!   checks cooperative cancellation periodically, and temporary buffers charge working memory.

use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use crate::anti_join::error::AntiJoinError;
use crate::anti_join::eval::charge_comparison;
use crate::anti_join::memory::WorkingMemoryTracker;
use crate::exec::ExecContext;

/// Number of inner comparison steps between cooperative cancellation polls.
const CANCEL_CHECK_INTERVAL: usize = 256;

/// Evaluates case-sensitive SQL `LIKE` (`%` = 0+ chars, `_` = 1 char) with bounded work,
/// working-memory accounting, and cooperative cancellation.
pub(crate) fn eval_anti_like(
    text: &str,
    pattern: &str,
    exec_ctx: &ExecContext,
    dispatch_cancelled: &AtomicBool,
    comparisons_used: &mut usize,
    max_comparisons: usize,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<bool, AntiJoinError> {
    let mut guard = LikeWorkGuard {
        exec_ctx,
        dispatch_cancelled,
        comparisons_used,
        max_comparisons,
        steps_since_cancel: 0,
    };
    guard.check_cancelled()?;

    if text.is_ascii() && pattern.is_ascii() {
        return match_like_slices(
            text.as_bytes(),
            pattern.as_bytes(),
            b'%',
            b'_',
            &mut guard,
            working_memory,
        );
    }

    let text_char_count = text.chars().count();
    let pat_char_count = pattern.chars().count();
    let buf_bytes = text_char_count
        .saturating_add(pat_char_count)
        .saturating_mul(std::mem::size_of::<char>());
    working_memory.charge(buf_bytes)?;
    let text_chars: Vec<char> = text.chars().collect();
    let pat_chars: Vec<char> = pattern.chars().collect();
    let res = match_like_slices(
        &text_chars,
        &pat_chars,
        '%',
        '_',
        &mut guard,
        working_memory,
    );
    working_memory.release(buf_bytes);
    res
}

struct LikeWorkGuard<'a> {
    exec_ctx: &'a ExecContext,
    dispatch_cancelled: &'a AtomicBool,
    comparisons_used: &'a mut usize,
    max_comparisons: usize,
    steps_since_cancel: usize,
}

impl LikeWorkGuard<'_> {
    fn check_cancelled(&self) -> Result<(), AntiJoinError> {
        if self.exec_ctx.is_cancelled() || self.dispatch_cancelled.load(AtomicOrdering::SeqCst) {
            return Err(AntiJoinError::Cancelled);
        }
        Ok(())
    }

    fn charge_step(&mut self) -> Result<(), AntiJoinError> {
        self.steps_since_cancel = self.steps_since_cancel.saturating_add(1);
        if self.steps_since_cancel >= CANCEL_CHECK_INTERVAL {
            self.steps_since_cancel = 0;
            self.check_cancelled()?;
        }
        charge_comparison(self.comparisons_used, self.max_comparisons)
    }
}

fn match_like_slices<T: Copy + Eq>(
    text: &[T],
    pattern: &[T],
    pct: T,
    under: T,
    guard: &mut LikeWorkGuard<'_>,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<bool, AntiJoinError> {
    let Some(first_pct) = pattern.iter().position(|&c| c == pct) else {
        // No `%` wildcard: exact length + element-wise match.
        if text.len() != pattern.len() {
            guard.charge_step()?;
            return Ok(false);
        }
        if pattern.is_empty() {
            guard.charge_step()?;
            return Ok(true);
        }
        return match_exact_segment(text, pattern, under, guard);
    };
    let last_pct = pattern.iter().rposition(|&c| c == pct).unwrap_or(first_pct);

    let first = pattern.get(..first_pct).unwrap_or(&[]);
    let last = pattern.get(last_pct.saturating_add(1)..).unwrap_or(&[]);
    let middle_pattern = if first_pct < last_pct {
        pattern
            .get(first_pct.saturating_add(1)..last_pct)
            .unwrap_or(&[])
    } else {
        &[]
    };

    // Count required non-`%` characters in the middle while bounding work on repeated `%` runs.
    let mut remaining_middle_len = 0usize;
    let mut consecutive_pct_steps = 0usize;
    for &ch in middle_pattern {
        if ch == pct {
            consecutive_pct_steps = consecutive_pct_steps.saturating_add(1);
            if consecutive_pct_steps >= 64 {
                consecutive_pct_steps = 0;
                guard.charge_step()?;
            }
        } else {
            remaining_middle_len = remaining_middle_len.saturating_add(1);
        }
    }

    let min_len = first
        .len()
        .saturating_add(remaining_middle_len)
        .saturating_add(last.len());
    if min_len > text.len() {
        guard.charge_step()?;
        return Ok(false);
    }

    // Match anchored prefix.
    let Some(prefix_slice) = text.get(..first.len()) else {
        guard.charge_step()?;
        return Ok(false);
    };
    if !match_exact_segment(prefix_slice, first, under, guard)? {
        return Ok(false);
    }
    let mut pos = first.len();

    // Match anchored suffix (checked right-to-left to reject trailing mismatches quickly).
    let end = text.len().saturating_sub(last.len());
    let Some(suffix_slice) = text.get(end..) else {
        guard.charge_step()?;
        return Ok(false);
    };
    if !match_exact_segment_rev(suffix_slice, last, under, guard)? {
        return Ok(false);
    }

    if remaining_middle_len == 0 {
        if first.is_empty() && last.is_empty() {
            guard.charge_step()?;
        }
        return Ok(true);
    }

    // Match each non-empty middle segment greedily at the earliest non-overlapping position.
    for seg in middle_pattern.split(|&c| c == pct) {
        if seg.is_empty() {
            continue;
        }
        remaining_middle_len = remaining_middle_len.saturating_sub(seg.len());
        let search_end = end.saturating_sub(remaining_middle_len);
        let Some(window) = text.get(pos..search_end) else {
            return Ok(false);
        };
        let Some(rel) = find_earliest_segment(window, seg, under, guard, working_memory)? else {
            return Ok(false);
        };
        pos = pos.saturating_add(rel).saturating_add(seg.len());
    }

    Ok(true)
}

fn match_exact_segment<T: Copy + Eq>(
    text: &[T],
    seg: &[T],
    under: T,
    guard: &mut LikeWorkGuard<'_>,
) -> Result<bool, AntiJoinError> {
    for (&tc, &pc) in text.iter().zip(seg.iter()) {
        guard.charge_step()?;
        if pc != under && pc != tc {
            return Ok(false);
        }
    }
    Ok(true)
}

fn match_exact_segment_rev<T: Copy + Eq>(
    text: &[T],
    seg: &[T],
    under: T,
    guard: &mut LikeWorkGuard<'_>,
) -> Result<bool, AntiJoinError> {
    for (&tc, &pc) in text.iter().rev().zip(seg.iter().rev()) {
        guard.charge_step()?;
        if pc != under && pc != tc {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Finds the earliest offset `rel` in `window` where `seg` matches `window[rel..rel + seg.len()]`.
fn find_earliest_segment<T: Copy + Eq>(
    window: &[T],
    seg: &[T],
    under: T,
    guard: &mut LikeWorkGuard<'_>,
    working_memory: &mut WorkingMemoryTracker,
) -> Result<Option<usize>, AntiJoinError> {
    if seg.len() > window.len() {
        guard.charge_step()?;
        return Ok(None);
    }

    // Locate the longest contiguous non-wildcard literal run inside `seg`.
    let Some((run_start, run_len)) = longest_literal_run(seg, under) else {
        // Segment consists entirely of `_` wildcards: matches at offset 0.
        guard.charge_step()?;
        return Ok(Some(0));
    };

    let Some(run) = seg.get(run_start..run_start.saturating_add(run_len)) else {
        return Ok(None);
    };
    let tail_after_run = seg.len().saturating_sub(run_start).saturating_sub(run_len);
    let Some(haystack) = window.get(run_start..window.len().saturating_sub(tail_after_run)) else {
        return Ok(None);
    };

    let lps_bytes = run.len().saturating_mul(std::mem::size_of::<usize>());
    working_memory.charge(lps_bytes)?;
    let result = kmp_find_segment(window, haystack, seg, run, run_start, under, guard);
    working_memory.release(lps_bytes);
    result
}

fn longest_literal_run<T: Copy + Eq>(seg: &[T], under: T) -> Option<(usize, usize)> {
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    for (idx, &ch) in seg.iter().enumerate() {
        if ch == under {
            cur_len = 0;
        } else {
            if cur_len == 0 {
                cur_start = idx;
            }
            cur_len = cur_len.saturating_add(1);
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        }
    }
    if best_len == 0 {
        None
    } else {
        Some((best_start, best_len))
    }
}

fn kmp_find_segment<T: Copy + Eq>(
    window: &[T],
    haystack: &[T],
    seg: &[T],
    run: &[T],
    run_start: usize,
    under: T,
    guard: &mut LikeWorkGuard<'_>,
) -> Result<Option<usize>, AntiJoinError> {
    let lps = build_kmp_lps(run, guard)?;
    let run_end = run_start.saturating_add(run.len());
    let pure_literal = run_start == 0 && run.len() == seg.len();

    let mut j = 0usize;
    for (i, &hc) in haystack.iter().enumerate() {
        guard.charge_step()?;
        while j > 0 && run.get(j) != Some(&hc) {
            guard.charge_step()?;
            j = lps.get(j.saturating_sub(1)).copied().unwrap_or(0);
        }
        if run.get(j) == Some(&hc) {
            j = j.saturating_add(1);
            if j == run.len() {
                let rel = i.saturating_add(1).saturating_sub(run.len());
                if pure_literal {
                    return Ok(Some(rel));
                }
                if verify_segment_around_run(window, rel, seg, run_start, run_end, under, guard)? {
                    return Ok(Some(rel));
                }
                j = lps.get(j.saturating_sub(1)).copied().unwrap_or(0);
            }
        }
    }
    Ok(None)
}

fn build_kmp_lps<T: Copy + Eq>(
    pattern: &[T],
    guard: &mut LikeWorkGuard<'_>,
) -> Result<Vec<usize>, AntiJoinError> {
    let mut lps = vec![0usize; pattern.len()];
    let mut len = 0usize;
    let mut i = 1usize;
    while i < pattern.len() {
        guard.charge_step()?;
        if pattern.get(i) == pattern.get(len) {
            len = len.saturating_add(1);
            if let Some(slot) = lps.get_mut(i) {
                *slot = len;
            }
            i = i.saturating_add(1);
        } else if len > 0 {
            len = lps.get(len.saturating_sub(1)).copied().unwrap_or(0);
        } else {
            i = i.saturating_add(1);
        }
    }
    Ok(lps)
}

fn verify_segment_around_run<T: Copy + Eq>(
    window: &[T],
    rel: usize,
    seg: &[T],
    run_start: usize,
    run_end: usize,
    under: T,
    guard: &mut LikeWorkGuard<'_>,
) -> Result<bool, AntiJoinError> {
    let Some(candidate) = window.get(rel..rel.saturating_add(seg.len())) else {
        return Ok(false);
    };
    // Verify tail after `run` right-to-left first so trailing mismatches reject quickly.
    if let (Some(cand_tail), Some(seg_tail)) = (candidate.get(run_end..), seg.get(run_end..))
        && !match_exact_segment_rev(cand_tail, seg_tail, under, guard)?
    {
        return Ok(false);
    }
    if let (Some(cand_head), Some(seg_head)) = (candidate.get(..run_start), seg.get(..run_start))
        && !match_exact_segment_rev(cand_head, seg_head, under, guard)?
    {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit tests fail loudly"
)]
mod tests {
    use super::*;
    use crate::anti_join::basis::{
        DEFAULT_MAX_ANTI_JOIN_COMPARISONS, DEFAULT_MAX_ANTI_JOIN_WORKING_MEMORY_BYTES,
    };

    /// Simple DP reference oracle for exact case-sensitive SQL `LIKE` (`%` = 0+ chars, `_` = 1 char).
    fn dp_like_oracle(text: &str, pattern: &str) -> bool {
        let t: Vec<char> = text.chars().collect();
        let p: Vec<char> = pattern.chars().collect();
        let mut dp = vec![vec![false; p.len() + 1]; t.len() + 1];
        dp[0][0] = true;
        for j in 1..=p.len() {
            if p[j - 1] == '%' {
                dp[0][j] = dp[0][j - 1];
            }
        }
        for i in 1..=t.len() {
            for j in 1..=p.len() {
                dp[i][j] = match p[j - 1] {
                    '%' => dp[i][j - 1] || dp[i - 1][j],
                    '_' => dp[i - 1][j - 1],
                    c => c == t[i - 1] && dp[i - 1][j - 1],
                };
            }
        }
        dp[t.len()][p.len()]
    }

    // Regression CR-10 (Oracle: DP SQL LIKE reference): wildcard `%` takes precedence over literal
    // equality and matches DP oracle across ASCII, UTF-8, underscores, and overlapping KMP runs.
    #[test]
    fn eval_anti_like_agrees_with_dp_oracle_on_edge_cases() {
        let texts = [
            "", "%", "%%", "_", "a", "ab", "abc", "%abc", "%abx", "%a%b", "aaaab", "abababac",
            "é%ü", "éabcü",
        ];
        let patterns = [
            "", "%", "%%", "%%%", "_", "_%", "%_", "%c", "%%c", "%_%c", "a%a", "%a%b%", "%aa_b%",
            "%abac%", "%b", "%ü", "é_%ü", "a_c", "%_%_%",
        ];

        let exec_ctx = ExecContext::with_scopes(["Customer"]);
        let cancelled = AtomicBool::new(false);
        for text in texts {
            for pattern in patterns {
                let mut comps = 0usize;
                let mut mem = WorkingMemoryTracker::new(DEFAULT_MAX_ANTI_JOIN_WORKING_MEMORY_BYTES);
                let actual = eval_anti_like(
                    text,
                    pattern,
                    &exec_ctx,
                    &cancelled,
                    &mut comps,
                    DEFAULT_MAX_ANTI_JOIN_COMPARISONS,
                    &mut mem,
                )
                .expect("small pattern must succeed");
                let expected = dp_like_oracle(text, pattern);
                assert_eq!(
                    actual, expected,
                    "LIKE mismatch for text={text:?} pattern={pattern:?}"
                );
            }
        }
    }

    // Regression CR-7 (Oracle: RFC-11 §J08 linear complexity + bounded work + cancellation):
    // Adversarial suffix, middle, underscore-heavy, and repeated-% patterns stay linear and
    // honor both comparison budget and cooperative cancellation.
    #[test]
    fn eval_anti_like_bounds_adversarial_patterns_and_checks_cancellation() {
        let exec_ctx = ExecContext::with_scopes(["Customer"]);
        let cancelled = AtomicBool::new(false);

        // 1. CR-7 exact reproducer: "a".repeat(2*8192) LIKE "%" + "a".repeat(8192) + "b"
        let text = "a".repeat(2 * 8_192);
        let suffix_pat = format!("%{}b", "a".repeat(8_192));
        let mut comps = 0usize;
        let mut mem = WorkingMemoryTracker::new(DEFAULT_MAX_ANTI_JOIN_WORKING_MEMORY_BYTES);
        let matched = eval_anti_like(
            &text,
            &suffix_pat,
            &exec_ctx,
            &cancelled,
            &mut comps,
            DEFAULT_MAX_ANTI_JOIN_COMPARISONS,
            &mut mem,
        )
        .expect("suffix adversarial LIKE must finish well within budget");
        assert!(!matched);
        assert!(
            comps <= 10,
            "right-to-left suffix check must reject immediately, used {comps} comparisons"
        );

        // 2. Middle-segment KMP case: "a".repeat(2*8192) LIKE "%" + "a".repeat(8192) + "b%"
        let mid_pat = format!("%{}b%", "a".repeat(8_192));
        let mut mid_comps = 0usize;
        let matched_mid = eval_anti_like(
            &text,
            &mid_pat,
            &exec_ctx,
            &cancelled,
            &mut mid_comps,
            DEFAULT_MAX_ANTI_JOIN_COMPARISONS,
            &mut mem,
        )
        .expect("KMP middle adversarial LIKE must finish linearly within default budget");
        assert!(!matched_mid);
        assert!(
            mid_comps <= 60_000,
            "KMP middle scan must stay O(|text|+|pattern|), used {mid_comps}"
        );

        // 3. Underscore-heavy adversarial case fails closed under tight comparison budget.
        let wild_text = "a".repeat(4_096);
        let wild_pat = format!("%{}b%", "a_".repeat(1_024));
        let mut wild_comps = 0usize;
        let wild_tight = eval_anti_like(
            &wild_text,
            &wild_pat,
            &exec_ctx,
            &cancelled,
            &mut wild_comps,
            50,
            &mut mem,
        );
        assert!(matches!(
            wild_tight,
            Err(AntiJoinError::BudgetExceeded {
                limit: "maxComparisons",
                max: 50,
                ..
            })
        ));

        // 4. Repeated `%` pattern fails closed under tight budget without giant allocations.
        let many_pct = "%".repeat(10_000);
        let mut pct_comps = 0usize;
        let pct_tight = eval_anti_like(
            "abc",
            &many_pct,
            &exec_ctx,
            &cancelled,
            &mut pct_comps,
            5,
            &mut mem,
        );
        assert!(matches!(
            pct_tight,
            Err(AntiJoinError::BudgetExceeded {
                limit: "maxComparisons",
                max: 5,
                ..
            })
        ));

        // 5. Cooperative cancellation aborts immediately.
        let cancel_flag = AtomicBool::new(true);
        let mut cancel_comps = 0usize;
        let cancel_res = eval_anti_like(
            &text,
            &mid_pat,
            &exec_ctx,
            &cancel_flag,
            &mut cancel_comps,
            DEFAULT_MAX_ANTI_JOIN_COMPARISONS,
            &mut mem,
        );
        assert!(matches!(cancel_res, Err(AntiJoinError::Cancelled)));
    }
}
