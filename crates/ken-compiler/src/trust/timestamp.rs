//! Strict canonical UTC timestamps and half-open validity windows (`[validFrom, validUntil)`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::trust::error::TrustError;

/// Strict canonical ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Validates exact Gregorian calendar dates (including leap years) and exact
/// UTC formatting with zero ambient clock reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl UtcTimestamp {
    /// Parses a strict canonical `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidTimestamp`] if `input` does not match the
    /// exact 20-byte canonical UTC layout or names a non-existent calendar date.
    pub fn parse(input: &str) -> Result<Self, TrustError> {
        Self::parse_in_context(input, "$")
    }

    /// Parses a strict canonical UTC timestamp, tagging errors with `context`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidTimestamp`] on any lexical or calendar violation.
    pub fn parse_in_context(input: &str, context: &str) -> Result<Self, TrustError> {
        let bytes = input.as_bytes();
        if bytes.len() != 20
            || bytes.get(4) != Some(&b'-')
            || bytes.get(7) != Some(&b'-')
            || bytes.get(10) != Some(&b'T')
            || bytes.get(13) != Some(&b':')
            || bytes.get(16) != Some(&b':')
            || bytes.get(19) != Some(&b'Z')
        {
            return Err(TrustError::InvalidTimestamp {
                context: context.to_owned(),
                value: input.to_owned(),
            });
        }

        let year = parse_digits_u16(bytes.get(0..4), input, context)?;
        let month = parse_digits_u8(bytes.get(5..7), input, context)?;
        let day = parse_digits_u8(bytes.get(8..10), input, context)?;
        let hour = parse_digits_u8(bytes.get(11..13), input, context)?;
        let minute = parse_digits_u8(bytes.get(14..16), input, context)?;
        let second = parse_digits_u8(bytes.get(17..19), input, context)?;

        if !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return Err(TrustError::InvalidTimestamp {
                context: context.to_owned(),
                value: input.to_owned(),
            });
        }

        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// Formats this timestamp as its canonical 20-byte `YYYY-MM-DDTHH:MM:SSZ` string.
    #[must_use]
    pub fn to_canonical_string(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_canonical_string())
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Evaluation state of a [`ValidityWindow`] at a given [`UtcTimestamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum WindowStatus {
    /// Timestamp precedes `valid_from`.
    NotYetValid,
    /// Timestamp falls within `[valid_from, valid_until)`.
    Active,
    /// Timestamp is at or after `valid_until`.
    Expired,
}

/// Half-open UTC validity interval `[valid_from, valid_until)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidityWindow {
    valid_from: UtcTimestamp,
    valid_until: UtcTimestamp,
}

impl ValidityWindow {
    /// Constructs a validated half-open validity window `[valid_from, valid_until)`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::InvalidValidityWindow`] if `valid_from >= valid_until`.
    pub fn new(
        valid_from: UtcTimestamp,
        valid_until: UtcTimestamp,
        context: &str,
    ) -> Result<Self, TrustError> {
        if valid_from >= valid_until {
            return Err(TrustError::InvalidValidityWindow {
                context: context.to_owned(),
                valid_from: valid_from.to_canonical_string(),
                valid_until: valid_until.to_canonical_string(),
            });
        }
        Ok(Self {
            valid_from,
            valid_until,
        })
    }

    /// Inclusive lower bound of the validity window.
    #[must_use]
    pub const fn valid_from(self) -> UtcTimestamp {
        self.valid_from
    }

    /// Exclusive upper bound of the validity window.
    #[must_use]
    pub const fn valid_until(self) -> UtcTimestamp {
        self.valid_until
    }

    /// Classifies `at` against `[valid_from, valid_until)`.
    pub fn status_at(self, at: UtcTimestamp) -> WindowStatus {
        if at < self.valid_from {
            WindowStatus::NotYetValid
        } else if at >= self.valid_until {
            WindowStatus::Expired
        } else {
            WindowStatus::Active
        }
    }
}

fn parse_digits_u16(slice: Option<&[u8]>, raw: &str, context: &str) -> Result<u16, TrustError> {
    let Some(bytes) = slice else {
        return Err(TrustError::InvalidTimestamp {
            context: context.to_owned(),
            value: raw.to_owned(),
        });
    };
    let mut acc: u16 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(TrustError::InvalidTimestamp {
                context: context.to_owned(),
                value: raw.to_owned(),
            });
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u16::from(b - b'0')))
            .ok_or_else(|| TrustError::InvalidTimestamp {
                context: context.to_owned(),
                value: raw.to_owned(),
            })?;
    }
    Ok(acc)
}

fn parse_digits_u8(slice: Option<&[u8]>, raw: &str, context: &str) -> Result<u8, TrustError> {
    let val = parse_digits_u16(slice, raw, context)?;
    u8::try_from(val).map_err(|_| TrustError::InvalidTimestamp {
        context: context.to_owned(),
        value: raw.to_owned(),
    })
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
