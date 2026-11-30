//! Zatoshi amounts.
//!
//! Every amount in ZecGuard is an integer number of zatoshis held in a `u64`.
//! There are no floats anywhere in the policy path. All arithmetic is checked,
//! and any overflow is reported as an error so the caller can reject.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Zatoshis per ZEC.
pub const COIN: u64 = 100_000_000;

/// The maximum number of zatoshis that can ever exist (21 million ZEC).
pub const MAX_MONEY: u64 = 21_000_000 * COIN;

/// The ZIP-317 minimum transaction fee: two grace actions at 5,000 zat each.
pub const ZIP317_MIN_FEE: Zatoshis = Zatoshis(10_000);

/// A non-negative number of zatoshis, never larger than [`MAX_MONEY`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "u64", into = "u64")]
pub struct Zatoshis(u64);

/// Errors produced by amount parsing and arithmetic.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AmountError {
    /// The value is larger than [`MAX_MONEY`].
    #[error("amount exceeds the 21M ZEC supply limit")]
    ExceedsMaxMoney,
    /// A checked addition or multiplication overflowed.
    #[error("amount arithmetic overflowed")]
    Overflow,
    /// A decimal ZEC string did not match the strict grammar.
    #[error("malformed decimal ZEC amount")]
    Malformed,
}

impl Zatoshis {
    /// Zero zatoshis.
    pub const ZERO: Zatoshis = Zatoshis(0);

    /// Builds an amount, refusing anything above [`MAX_MONEY`].
    pub const fn from_u64(value: u64) -> Result<Self, AmountError> {
        if value > MAX_MONEY {
            Err(AmountError::ExceedsMaxMoney)
        } else {
            Ok(Zatoshis(value))
        }
    }

    /// Returns the raw zatoshi count.
    pub const fn into_u64(self) -> u64 {
        self.0
    }

    /// Returns `true` if the amount is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition. Fails on `u64` overflow and on results above [`MAX_MONEY`].
    pub fn checked_add(self, other: Zatoshis) -> Result<Zatoshis, AmountError> {
        let sum = self.0.checked_add(other.0).ok_or(AmountError::Overflow)?;
        Zatoshis::from_u64(sum)
    }

    /// Parses a decimal ZEC string such as `"0.1"` or `"12.00000001"`.
    ///
    /// The grammar is deliberately narrow, because amounts often come from text
    /// an attacker controls (ZIP-321 URIs, invoices, model output):
    ///
    /// - ASCII digits only, with at most one `.`;
    /// - at most 8 fractional digits;
    /// - no sign, no exponent, no whitespace, no thousands separators;
    /// - no leading zeros in the integer part (other than a single `0`);
    /// - at least one digit on each side of a `.` if a `.` is present.
    pub fn parse_zec(input: &str) -> Result<Zatoshis, AmountError> {
        let (int_part, frac_part) = match input.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (input, None),
        };

        if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AmountError::Malformed);
        }
        if int_part.len() > 1 && int_part.starts_with('0') {
            return Err(AmountError::Malformed);
        }
        // 21,000,000 has 8 digits. Anything longer is out of range before we
        // even try to parse it, and this keeps the `u64` parse below safe.
        if int_part.len() > 8 {
            return Err(AmountError::ExceedsMaxMoney);
        }

        let whole: u64 = int_part.parse().map_err(|_| AmountError::Malformed)?;
        let mut zat = whole.checked_mul(COIN).ok_or(AmountError::Overflow)?;

        if let Some(frac) = frac_part {
            if frac.is_empty() || frac.len() > 8 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AmountError::Malformed);
            }
            let mut frac_zat: u64 = frac.parse().map_err(|_| AmountError::Malformed)?;
            for _ in frac.len()..8 {
                frac_zat = frac_zat.checked_mul(10).ok_or(AmountError::Overflow)?;
            }
            zat = zat.checked_add(frac_zat).ok_or(AmountError::Overflow)?;
        }

        Zatoshis::from_u64(zat)
    }
}

impl TryFrom<u64> for Zatoshis {
    type Error = AmountError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Zatoshis::from_u64(value)
    }
}

impl From<Zatoshis> for u64 {
    fn from(value: Zatoshis) -> Self {
        value.0
    }
}

impl fmt::Display for Zatoshis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Integer division and remainder by a non-zero constant cannot overflow.
        #[allow(clippy::arithmetic_side_effects)]
        let (whole, frac) = (self.0 / COIN, self.0 % COIN);
        write!(f, "{whole}.{frac:08} ZEC")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_values() {
        assert_eq!(Zatoshis::parse_zec("0").unwrap().into_u64(), 0);
        assert_eq!(Zatoshis::parse_zec("0.1").unwrap().into_u64(), 10_000_000);
        assert_eq!(Zatoshis::parse_zec("1").unwrap().into_u64(), COIN);
        assert_eq!(
            Zatoshis::parse_zec("12.00000001").unwrap().into_u64(),
            1_200_000_001
        );
        assert_eq!(
            Zatoshis::parse_zec("21000000").unwrap().into_u64(),
            MAX_MONEY
        );
    }

    #[test]
    fn rejects_loose_grammar() {
        for bad in [
            "",
            ".",
            "1.",
            ".5",
            "+1",
            "-1",
            "1e3",
            " 1",
            "1 ",
            "01",
            "1,000",
            "0.123456789",
            "1..2",
            "0x10",
            "１",
            "NaN",
            "inf",
        ] {
            assert!(Zatoshis::parse_zec(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn rejects_values_above_supply() {
        assert_eq!(
            Zatoshis::parse_zec("21000000.00000001"),
            Err(AmountError::ExceedsMaxMoney)
        );
        assert_eq!(
            Zatoshis::parse_zec("99999999999999999999"),
            Err(AmountError::ExceedsMaxMoney)
        );
        assert_eq!(
            Zatoshis::from_u64(u64::MAX),
            Err(AmountError::ExceedsMaxMoney)
        );
    }

    #[test]
    fn checked_add_never_wraps() {
        let max = Zatoshis::from_u64(MAX_MONEY).unwrap();
        let one = Zatoshis::from_u64(1).unwrap();
        assert_eq!(max.checked_add(one), Err(AmountError::ExceedsMaxMoney));
        assert_eq!(max.checked_add(Zatoshis::ZERO), Ok(max));
    }

    #[test]
    fn serde_rejects_out_of_range() {
        let ok: Zatoshis = serde_json::from_str("10000000").unwrap();
        assert_eq!(ok.into_u64(), 10_000_000);
        assert!(serde_json::from_str::<Zatoshis>("18446744073709551615").is_err());
        assert!(serde_json::from_str::<Zatoshis>("-1").is_err());
        assert!(serde_json::from_str::<Zatoshis>("1.5").is_err());
    }

    #[test]
    fn displays_as_zec() {
        assert_eq!(
            Zatoshis::from_u64(10_000_001).unwrap().to_string(),
            "0.10000001 ZEC"
        );
    }
}
