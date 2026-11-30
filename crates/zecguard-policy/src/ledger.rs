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
        self.totals_inner(now, None)
    }

    /// Totals for the current windows, leaving out the reservation held under
    /// `key`. Used to re-check a held payment against the caps at the moment
    /// a human confirms it.
    pub fn totals_excluding(
        &mut self,
        now: u64,
        key: &IdempotencyKey,
    ) -> Result<WindowTotals, AmountError> {
        self.totals_inner(now, Some(key))
    }

    fn totals_inner(
        &mut self,
        now: u64,
        skip: Option<&IdempotencyKey>,
    ) -> Result<WindowTotals, AmountError> {
        self.purge(now);
        let mut t = WindowTotals::default();
        for s in self.spends.iter().filter(|s| Some(&s.key) != skip) {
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

    /// Moves the reservation held under `key` to time `now`, replacing it
    /// with `total`. A confirmed hold is spent when the human confirms it,
    /// not when it was proposed, so its budget must count against the
    /// windows that contain the confirmation. `now` is never earlier than any
    /// existing entry (the engine refuses backwards clocks), so the queue
    /// stays ordered by time.
    pub fn retime(&mut self, key: &IdempotencyKey, now: u64, total: Zatoshis) {
        self.release(key);
        self.reserve(now, total, *key);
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
    fn totals_excluding_skips_one_reservation() {
        let mut l = Ledger::new();
        l.reserve(0, z(10), k(1));
        l.reserve(1, z(5), k(2));
        let t = l.totals_excluding(2, &k(1)).unwrap();
        assert_eq!((t.hour_zat, t.hour_count), (z(5), 1));
    }

    #[test]
    fn retime_moves_a_reservation_into_the_current_window() {
        let mut l = Ledger::new();
        l.reserve(0, z(10), k(1));
        // Aged out of the hour window...
        assert_eq!(l.totals(HOUR).unwrap().hour_zat, Zatoshis::ZERO);
        // ...but once re-timed to the confirmation it counts again.
        l.retime(&k(1), HOUR, z(10));
        let t = l.totals(HOUR).unwrap();
        assert_eq!((t.hour_zat, t.hour_count, t.day_count), (z(10), 1, 1));
    }

    #[test]
    fn proposal_counter_expires_after_an_hour() {
        let mut l = Ledger::new();
        assert_eq!(l.note_proposal(0), 1);
        assert_eq!(l.note_proposal(10), 2);
        assert_eq!(l.note_proposal(HOUR + 10), 1);
    }
}
