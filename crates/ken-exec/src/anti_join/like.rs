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
use crate::like::{LikeWorkHooks, eval_sql_like_bounded};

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
    let mut hooks = AntiLikeHooks {
        exec_ctx,
        dispatch_cancelled,
        comparisons_used,
        max_comparisons,
        working_memory,
    };
    eval_sql_like_bounded(text, pattern, &mut hooks)
}

struct AntiLikeHooks<'a> {
    exec_ctx: &'a ExecContext,
    dispatch_cancelled: &'a AtomicBool,
    comparisons_used: &'a mut usize,
    max_comparisons: usize,
    working_memory: &'a mut WorkingMemoryTracker,
}

impl LikeWorkHooks for AntiLikeHooks<'_> {
    type Error = AntiJoinError;

    fn check_cancelled(&self) -> Result<(), Self::Error> {
        if self.exec_ctx.is_cancelled() || self.dispatch_cancelled.load(AtomicOrdering::SeqCst) {
            return Err(AntiJoinError::Cancelled);
        }
        Ok(())
    }

    fn charge_comparison(&mut self) -> Result<(), Self::Error> {
        charge_comparison(self.comparisons_used, self.max_comparisons)
    }

    fn charge_memory(&mut self, bytes: usize) -> Result<(), Self::Error> {
        self.working_memory.charge(bytes)
    }

    fn release_memory(&mut self, bytes: usize) {
        self.working_memory.release(bytes);
    }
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
