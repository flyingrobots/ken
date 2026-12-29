//! Frozen pre-allocation and validation limits for RFC 10 evidence records.
//!
//! Bounds decoding depth, raw byte size, segments, requirements, proof steps,
//! and sort work **before** allocating untrusted payloads or running sorts.

use crate::evidence::EvidenceError;

/// Default maximum UTF-8 byte length of any single serialized RFC 10 record (1 MiB).
pub const MAX_RECORD_BYTES: usize = 1_048_576;
/// Default maximum JSON container nesting depth (matching `ken-canon`).
pub const MAX_JSON_DEPTH: usize = 64;
/// Default maximum ordered subjects in a single footprint.
pub const MAX_SUBJECTS: usize = 16;
/// Default maximum normalized requirements in a single footprint.
pub const MAX_REQUIREMENTS: usize = 256;
/// Default maximum explicit plan alternatives in a single footprint.
pub const MAX_ALTERNATIVES: usize = 32;
/// Default maximum segment descriptors in a coverage manifest.
pub const MAX_SEGMENTS: usize = 1_024;
/// Default maximum coverage claims in a coverage manifest.
pub const MAX_CLAIMS: usize = 2_048;
/// Default maximum proof steps (obligations in a decision or bindings across alternatives).
pub const MAX_PROOF_STEPS: usize = 1_024;
/// Default maximum fields/columns or grain dimensions per requirement, segment, or schema.
pub const MAX_FIELDS_PER_RECORD: usize = 256;
/// Default maximum members in a single finite key set predicate.
pub const MAX_KEY_SET_MEMBERS: usize = 1_024;
/// Default maximum rows in an `ObservedValues` record.
pub const MAX_OBSERVED_ROWS: usize = 10_000;
/// Default maximum cumulative sort work units (`n * ceil(log2(n))`) per record.
pub const MAX_SORT_WORK: usize = 65_536;
/// Default maximum UTF-8 byte length for a single identifier string.
pub const MAX_IDENTIFIER_BYTES: usize = 512;

/// Explicit decoding and validation limits for RFC 10 evidence records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceLimits {
    /// Maximum input JSON byte length checked before decoding.
    pub max_record_bytes: usize,
    /// Maximum JSON container nesting depth checked before decoding.
    pub max_json_depth: usize,
    /// Maximum ordered subjects per footprint.
    pub max_subjects: usize,
    /// Maximum requirements per footprint.
    pub max_requirements: usize,
    /// Maximum plan alternatives per footprint.
    pub max_alternatives: usize,
    /// Maximum segment descriptors per coverage manifest.
    pub max_segments: usize,
    /// Maximum coverage claims per coverage manifest.
    pub max_claims: usize,
    /// Maximum proof steps (decision obligations or alternative requirement bindings).
    pub max_proof_steps: usize,
    /// Maximum fields, schema columns, or grain dimensions per record.
    pub max_fields_per_record: usize,
    /// Maximum members in a single finite key set.
    pub max_key_set_members: usize,
    /// Maximum rows in an observed-values record.
    pub max_observed_rows: usize,
    /// Maximum cumulative sort work units across all canonical sorts in a record.
    pub max_sort_work: usize,
    /// Maximum byte length for any single identifier string.
    pub max_identifier_bytes: usize,
}

impl EvidenceLimits {
    /// Frozen default limits for `ken.evidence-*/v1` wire records.
    pub const DEFAULT: Self = Self {
        max_record_bytes: MAX_RECORD_BYTES,
        max_json_depth: MAX_JSON_DEPTH,
        max_subjects: MAX_SUBJECTS,
        max_requirements: MAX_REQUIREMENTS,
        max_alternatives: MAX_ALTERNATIVES,
        max_segments: MAX_SEGMENTS,
        max_claims: MAX_CLAIMS,
        max_proof_steps: MAX_PROOF_STEPS,
        max_fields_per_record: MAX_FIELDS_PER_RECORD,
        max_key_set_members: MAX_KEY_SET_MEMBERS,
        max_observed_rows: MAX_OBSERVED_ROWS,
        max_sort_work: MAX_SORT_WORK,
        max_identifier_bytes: MAX_IDENTIFIER_BYTES,
    };
}

impl Default for EvidenceLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Mutable sort-work budget accumulator tracked across canonicalization of one record.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SortWorkBudget {
    used: usize,
    max: usize,
}

impl SortWorkBudget {
    pub(crate) const fn new(max: usize) -> Self {
        Self { used: 0, max }
    }

    pub(crate) fn charge(&mut self, len: usize, context: &str) -> Result<(), EvidenceError> {
        let units = sort_work_units(len);
        let next = self.used.saturating_add(units);
        if next > self.max {
            return Err(EvidenceError::LimitExceeded {
                limit: "maxSortWork",
                context: context.to_owned(),
                observed: next,
                max: self.max,
            });
        }
        self.used = next;
        Ok(())
    }
}

/// Estimates worst-case comparison work `n * ceil(log2(n))` for sorting `len` items.
#[must_use]
pub(crate) fn sort_work_units(len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    let ceil_log2 = usize::try_from((len - 1).ilog2() + 1).unwrap_or(usize::BITS as usize);
    len.saturating_mul(ceil_log2)
}

/// Checks byte size and container nesting depth in a single zero-allocation pass
/// before invoking `ken_canon::decode_strict_json`.
///
/// # Errors
///
/// Returns [`EvidenceError::LimitExceeded`] when input bytes exceed
/// `limits.max_record_bytes` or nesting depth exceeds `limits.max_json_depth`.
pub(crate) fn precheck_json_bounds(
    input: &str,
    limits: &EvidenceLimits,
) -> Result<(), EvidenceError> {
    let bytes = input.as_bytes();
    if bytes.len() > limits.max_record_bytes {
        return Err(EvidenceError::LimitExceeded {
            limit: "maxRecordBytes",
            context: "$".to_owned(),
            observed: bytes.len(),
            max: limits.max_record_bytes,
        });
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > limits.max_json_depth {
                    return Err(EvidenceError::LimitExceeded {
                        limit: "maxJsonDepth",
                        context: "$".to_owned(),
                        observed: depth,
                        max: limits.max_json_depth,
                    });
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Enforces a collection cardinality limit before allocating or processing items.
pub(crate) fn check_count_limit(
    limit: &'static str,
    context: &str,
    observed: usize,
    max: usize,
) -> Result<(), EvidenceError> {
    if observed > max {
        return Err(EvidenceError::LimitExceeded {
            limit,
            context: context.to_owned(),
            observed,
            max,
        });
    }
    Ok(())
}
