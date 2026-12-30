//! Bounded, cooperatively cancellable, wildcard-first case-sensitive SQL `LIKE` matcher
//! shared by forward and anti-join executors (`RFC-11` §J08).
//!
//! Guarantees:
//! - `%` is always parsed as a wildcard before literal character equality (`'%abc' LIKE '%c'`
//!   matches just like `'abc' LIKE '%c'`).
//! - Splits patterns on `%` into prefix, suffix, and greedy earliest-match middle segments.
//!   Pure literal middle segments match in strict `O(|text| + |pattern|)` time via KMP, and
//!   `_`-containing middle segments anchor via KMP on their longest literal run.
//! - Every inner comparison step charges the caller's comparison budget and checks
//!   cooperative cancellation periodically, and temporary buffers charge working memory.

/// Number of inner comparison steps between cooperative cancellation polls.
pub(crate) const CANCEL_CHECK_INTERVAL: usize = 256;

/// Accounting and cancellation hooks supplied by a join executor to [`eval_sql_like_bounded`].
pub(crate) trait LikeWorkHooks {
    /// Executor-specific error type returned on cancellation or budget exhaustion.
    type Error;

    /// Checks whether cooperative cancellation has been requested.
    fn check_cancelled(&self) -> Result<(), Self::Error>;

    /// Charges one internal comparison step against the executor's comparison budget.
    fn charge_comparison(&mut self) -> Result<(), Self::Error>;

    /// Charges `bytes` of temporary working memory (for non-ASCII char buffers or KMP LPS tables).
    fn charge_memory(&mut self, bytes: usize) -> Result<(), Self::Error>;

    /// Releases `bytes` of temporary working memory previously charged via [`Self::charge_memory`].
    fn release_memory(&mut self, bytes: usize);
}

/// Evaluates case-sensitive SQL `LIKE` (`%` = 0+ chars, `_` = 1 char) with bounded work,
/// working-memory accounting, and periodic cooperative cancellation.
pub(crate) fn eval_sql_like_bounded<H: LikeWorkHooks>(
    text: &str,
    pattern: &str,
    hooks: &mut H,
) -> Result<bool, H::Error> {
    let mut guard = LikeWorkGuard {
        hooks,
        steps_since_cancel: 0,
    };
    guard.check_cancelled()?;

    if text.is_ascii() && pattern.is_ascii() {
        return match_like_slices(text.as_bytes(), pattern.as_bytes(), b'%', b'_', &mut guard);
    }

    let text_char_count = text.chars().count();
    let pat_char_count = pattern.chars().count();
    let buf_bytes = text_char_count
        .saturating_add(pat_char_count)
        .saturating_mul(std::mem::size_of::<char>());
    guard.hooks.charge_memory(buf_bytes)?;
    let text_chars: Vec<char> = text.chars().collect();
    let pat_chars: Vec<char> = pattern.chars().collect();
    let res = match_like_slices(&text_chars, &pat_chars, '%', '_', &mut guard);
    guard.hooks.release_memory(buf_bytes);
    res
}

struct LikeWorkGuard<'a, H: LikeWorkHooks> {
    hooks: &'a mut H,
    steps_since_cancel: usize,
}

impl<H: LikeWorkHooks> LikeWorkGuard<'_, H> {
    fn check_cancelled(&self) -> Result<(), H::Error> {
        self.hooks.check_cancelled()
    }

    fn charge_step(&mut self) -> Result<(), H::Error> {
        self.steps_since_cancel = self.steps_since_cancel.saturating_add(1);
        if self.steps_since_cancel >= CANCEL_CHECK_INTERVAL {
            self.steps_since_cancel = 0;
            self.check_cancelled()?;
        }
        self.hooks.charge_comparison()
    }
}

fn match_like_slices<T: Copy + Eq, H: LikeWorkHooks>(
    text: &[T],
    pattern: &[T],
    pct: T,
    under: T,
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<bool, H::Error> {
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

    // Count required non-`%` characters in the middle while bounding scan work on long patterns.
    let mut remaining_middle_len = 0usize;
    let mut scan_steps = 0usize;
    for &ch in middle_pattern {
        if ch != pct {
            remaining_middle_len = remaining_middle_len.saturating_add(1);
        }
        scan_steps = scan_steps.saturating_add(1);
        if scan_steps >= 64 {
            scan_steps = 0;
            guard.charge_step()?;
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
        let Some(rel) = find_earliest_segment(window, seg, under, guard)? else {
            return Ok(false);
        };
        pos = pos.saturating_add(rel).saturating_add(seg.len());
    }

    Ok(true)
}

fn match_exact_segment<T: Copy + Eq, H: LikeWorkHooks>(
    text: &[T],
    seg: &[T],
    under: T,
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<bool, H::Error> {
    for (&tc, &pc) in text.iter().zip(seg.iter()) {
        guard.charge_step()?;
        if pc != under && pc != tc {
            return Ok(false);
        }
    }
    Ok(true)
}

fn match_exact_segment_rev<T: Copy + Eq, H: LikeWorkHooks>(
    text: &[T],
    seg: &[T],
    under: T,
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<bool, H::Error> {
    for (&tc, &pc) in text.iter().rev().zip(seg.iter().rev()) {
        guard.charge_step()?;
        if pc != under && pc != tc {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Finds the earliest offset `rel` in `window` where `seg` matches `window[rel..rel + seg.len()]`.
fn find_earliest_segment<T: Copy + Eq, H: LikeWorkHooks>(
    window: &[T],
    seg: &[T],
    under: T,
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<Option<usize>, H::Error> {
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
    guard.hooks.charge_memory(lps_bytes)?;
    let result = kmp_find_segment(window, haystack, seg, run, run_start, under, guard);
    guard.hooks.release_memory(lps_bytes);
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

fn kmp_find_segment<T: Copy + Eq, H: LikeWorkHooks>(
    window: &[T],
    haystack: &[T],
    seg: &[T],
    run: &[T],
    run_start: usize,
    under: T,
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<Option<usize>, H::Error> {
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

fn build_kmp_lps<T: Copy + Eq, H: LikeWorkHooks>(
    pattern: &[T],
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<Vec<usize>, H::Error> {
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

fn verify_segment_around_run<T: Copy + Eq, H: LikeWorkHooks>(
    window: &[T],
    rel: usize,
    seg: &[T],
    run_start: usize,
    run_end: usize,
    under: T,
    guard: &mut LikeWorkGuard<'_, H>,
) -> Result<bool, H::Error> {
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
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum StubErr {
        Cancelled,
        MaxComparisons,
        MaxMemory,
    }

    struct StubHooks {
        cancelled: AtomicBool,
        cancel_after_step: Option<usize>,
        comparisons: usize,
        max_comparisons: usize,
        current_memory: usize,
        peak_memory: usize,
        max_memory: usize,
    }

    impl StubHooks {
        fn new(max_comparisons: usize, max_memory: usize) -> Self {
            Self {
                cancelled: AtomicBool::new(false),
                cancel_after_step: None,
                comparisons: 0,
                max_comparisons,
                current_memory: 0,
                peak_memory: 0,
                max_memory,
            }
        }
    }

    impl LikeWorkHooks for StubHooks {
        type Error = StubErr;

        fn check_cancelled(&self) -> Result<(), Self::Error> {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(StubErr::Cancelled);
            }
            Ok(())
        }

        fn charge_comparison(&mut self) -> Result<(), Self::Error> {
            let next = self.comparisons.saturating_add(1);
            if next > self.max_comparisons {
                return Err(StubErr::MaxComparisons);
            }
            self.comparisons = next;
            if self.cancel_after_step == Some(next) {
                self.cancelled.store(true, Ordering::SeqCst);
            }
            Ok(())
        }

        fn charge_memory(&mut self, bytes: usize) -> Result<(), Self::Error> {
            let next = self.current_memory.saturating_add(bytes);
            if next > self.max_memory {
                return Err(StubErr::MaxMemory);
            }
            self.current_memory = next;
            if next > self.peak_memory {
                self.peak_memory = next;
            }
            Ok(())
        }

        fn release_memory(&mut self, bytes: usize) {
            self.current_memory = self.current_memory.saturating_sub(bytes);
        }
    }

    #[test]
    fn mid_match_cancellation_aborts_at_cancel_check_interval_and_releases_memory() {
        // Oracle: RFC-11 §J08 (periodic cancellation during LIKE aborts promptly and frees buffers).
        let text = "a".repeat(2_000);
        let pattern = format!("%{}b%", "a".repeat(1_000));
        let mut hooks = StubHooks::new(100_000, 1024 * 1024);
        hooks.cancel_after_step = Some(1);

        let res = eval_sql_like_bounded(&text, &pattern, &mut hooks);
        assert_eq!(res, Err(StubErr::Cancelled));
        assert!(
            hooks.comparisons <= CANCEL_CHECK_INTERVAL,
            "mid-match cancel must halt at CANCEL_CHECK_INTERVAL, used {} steps",
            hooks.comparisons
        );
        assert_eq!(
            hooks.current_memory, 0,
            "temporary KMP LPS memory must be released on cancellation"
        );
        assert!(
            hooks.peak_memory > 0,
            "KMP LPS allocation must be charged to working memory"
        );
    }

    #[test]
    fn non_ascii_buffer_respects_working_memory_budget_and_releases_on_completion() {
        // Oracle: RFC-11 §J08 (temporary UTF-8 char buffers respect max_working_memory_bytes).
        let text = "é".repeat(500);
        let pattern = format!("%{}ü%", "é".repeat(250));

        let mut tight_hooks = StubHooks::new(100_000, 64);
        assert_eq!(
            eval_sql_like_bounded(&text, &pattern, &mut tight_hooks),
            Err(StubErr::MaxMemory)
        );
        assert_eq!(tight_hooks.current_memory, 0);

        let mut ok_hooks = StubHooks::new(100_000, 1024 * 1024);
        assert_eq!(
            eval_sql_like_bounded(&text, &pattern, &mut ok_hooks),
            Ok(false)
        );
        assert_eq!(ok_hooks.current_memory, 0);
        assert!(ok_hooks.peak_memory >= 750 * std::mem::size_of::<char>());
    }
}
