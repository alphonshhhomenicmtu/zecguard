//! Rolling-window spend and velocity accounting.
//!
//! The ledger records every payment the engine has approved or reserved
//! (held payments reserve budget until a human confirms or denies them, so a
//! queue of holds cannot be used to overshoot a cap). It also records every
//! proposal, of any outcome, for the velocity breaker.
//!
//! Sums use checked arithmetic. If a sum cannot be computed, the caller
//! treats that as a cap breach.

use std::collections::VecDeque;

use crate::amount::{AmountError, Zatoshis};
use crate::idempotency::IdempotencyKey;

/// One hour in seconds.
pub const HOUR: u64 = 60 * 60;
/// One day in seconds.
pub const DAY: u64 = 24 * HOUR;

#[derive(Clone, Debug)]
struct Spend {
    at: u64,
    total: Zatoshis,
    key: IdempotencyKey,
}

/// Totals inside the rolling windows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowTotals {
    /// Spend in the last hour.
    pub hour_zat: Zatoshis,
    /// Spend in the last 24 hours.
    pub day_zat: Zatoshis,
    /// Payments in the last hour.
    pub hour_count: u32,
    /// Payments in the last 24 hours.
    pub day_count: u32,
}

/// Rolling ledger of spends and proposals.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    spends: VecDeque<Spend>,
    proposals: VecDeque<u64>,
}

fn in_window(at: u64, now: u64, window: u64) -> bool {
    at.saturating_add(window) > now
}

impl Ledger {
    /// Creates an empty ledger.
    pub fn new() -> Self {
        Ledger::default()
    }

    /// Drops entries older than 24 hours (spends) or 1 hour (proposals).
    pub fn purge(&mut self, now: u64) {
        while self
            .spends
            .front()
            .is_some_and(|s| !in_window(s.at, now, DAY))
        {
            self.spends.pop_front();
        }
        while self
            .proposals
            .front()
            .is_some_and(|&t| !in_window(t, now, HOUR))
        {
            self.proposals.pop_front();
        }
    }

    /// Records a proposal and returns how many proposals fall in the last hour,
    /// including this one.
    pub fn note_proposal(&mut self, now: u64) -> u32 {
        self.purge(now);
        self.proposals.push_back(now);
        u32::try_from(self.proposals.len()).unwrap_or(u32::MAX)
    }

    /// Totals for the current windows.
    pub fn totals(&mut self, now: u64) -> Result<WindowTotals, AmountError> {
        self.purge(now);
        let mut t = WindowTotals::default();
        for s in &self.spends {
            t.day_zat = t.day_zat.checked_add(s.total)?;
            t.day_count = t.day_count.checked_add(1).ok_or(AmountError::Overflow)?;
            if in_window(s.at, now, HOUR) {
                t.hour_zat = t.hour_zat.checked_add(s.total)?;
                t.hour_count = t.hour_count.checked_add(1).ok_or(AmountError::Overflow)?;
            }
        }
        Ok(t)
    }

    /// Reserves budget for an approved or held payment.
    pub fn reserve(&mut self, now: u64, total: Zatoshis, key: IdempotencyKey) {
        self.spends.push_back(Spend {
            at: now,
            total,
            key,
        });
    }

    /// Releases a reservation (a hold that was denied or expired).
    pub fn release(&mut self, key: &IdempotencyKey) {
        self.spends.retain(|s| &s.key != key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(v: u64) -> Zatoshis {
        Zatoshis::from_u64(v).unwrap()
    }
    fn k(i: u64) -> IdempotencyKey {
        IdempotencyKey::compute("a", z(i), None, "x")
    }

    #[test]
    fn windows_roll_forward() {
        let mut l = Ledger::new();
        l.reserve(0, z(10), k(1));
        l.reserve(HOUR - 1, z(5), k(2));
        let t = l.totals(HOUR).unwrap();
        assert_eq!((t.hour_zat, t.hour_count), (z(5), 1));
        assert_eq!((t.day_zat, t.day_count), (z(15), 2));
        let t = l.totals(DAY + HOUR).unwrap();
        assert_eq!(t, WindowTotals::default());
    }

    #[test]
    fn release_frees_budget() {
        let mut l = Ledger::new();
        l.reserve(0, z(10), k(1));
        l.release(&k(1));
        assert_eq!(l.totals(1).unwrap().day_zat, Zatoshis::ZERO);
    }

    #[test]
    fn proposal_counter_expires_after_an_hour() {
        let mut l = Ledger::new();
        assert_eq!(l.note_proposal(0), 1);
        assert_eq!(l.note_proposal(10), 2);
        assert_eq!(l.note_proposal(HOUR + 10), 1);
    }
}
