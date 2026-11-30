//! Retry protection.
//!
//! Agents retry when a call times out. Without a lock, one invoice can be paid
//! two or three times. ZecGuard fingerprints each proposal over its canonical
//! `(recipient, amount, memo, invoice id)` tuple and remembers the first
//! verdict for a bounded time. A repeat inside that window is rejected and
//! points back to the original verdict; it is never approved a second time.
//!
//! The fee is deliberately left out of the fingerprint: a retry that bumps
//! the fee is still the same payment.
//!
//! The store is bounded. When it is full of live entries, new proposals are
//! rejected rather than evicting a live fingerprint, because eviction would
//! reopen the double-pay window.

use std::collections::HashMap;
use std::fmt;

use sha2::{Digest, Sha256};

use crate::amount::Zatoshis;
use crate::engine::Verdict;

/// A SHA-256 proposal fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdempotencyKey(pub [u8; 32]);

impl IdempotencyKey {
    /// Computes the fingerprint. Every field is length-prefixed so that no two
    /// distinct tuples can serialize to the same bytes.
    pub fn compute(
        recipient: &str,
        amount: Zatoshis,
        memo: Option<&str>,
        invoice_id: &str,
    ) -> Self {
        let mut h = Sha256::new();
        h.update(b"zecguard:idempotency:v1");
        put(&mut h, recipient.as_bytes());
        h.update(amount.into_u64().to_be_bytes());
        match memo {
            Some(m) => {
                h.update([1u8]);
                put(&mut h, m.as_bytes());
            }
            None => h.update([0u8]),
        }
        put(&mut h, invoice_id.as_bytes());
        IdempotencyKey(h.finalize().into())
    }

    /// Lowercase hex encoding.
    pub fn to_hex(&self) -> String {
        crate::hex::encode(&self.0)
    }
}

impl fmt::Debug for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdempotencyKey({})", self.to_hex())
    }
}

impl fmt::Display for IdempotencyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn put(h: &mut Sha256, bytes: &[u8]) {
    h.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
    h.update(bytes);
}

/// What the store remembers about a fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// When the fingerprint was first recorded.
    pub first_seen: u64,
    /// The verdict given the first time.
    pub verdict: Verdict,
}

/// Outcome of [`IdempotencyStore::check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// Not seen inside the TTL. Safe to evaluate.
    Fresh,
    /// Seen before; carries the original record.
    Duplicate(Seen),
    /// The store is full of live entries.
    Full,
}

/// A TTL-bounded, capacity-bounded fingerprint store.
#[derive(Clone, Debug)]
pub struct IdempotencyStore {
    ttl_secs: u64,
    capacity: usize,
    entries: HashMap<IdempotencyKey, Seen>,
}

impl IdempotencyStore {
    /// Creates an empty store.
    pub fn new(ttl_secs: u64, capacity: usize) -> Self {
        IdempotencyStore {
            ttl_secs,
            capacity,
            entries: HashMap::new(),
        }
    }

    /// Drops entries older than the TTL.
    pub fn purge(&mut self, now: u64) {
        let ttl = self.ttl_secs;
        self.entries
            .retain(|_, s| s.first_seen.saturating_add(ttl) > now);
    }

    /// Looks up a key without recording it.
    pub fn check(&mut self, key: &IdempotencyKey, now: u64) -> Lookup {
        self.purge(now);
        if let Some(seen) = self.entries.get(key) {
            return Lookup::Duplicate(seen.clone());
        }
        if self.entries.len() >= self.capacity {
            return Lookup::Full;
        }
        Lookup::Fresh
    }

    /// Records the first verdict for a key. Never overwrites an existing entry.
    pub fn record(&mut self, key: IdempotencyKey, now: u64, verdict: Verdict) {
        self.entries.entry(key).or_insert(Seen {
            first_seen: now,
            verdict,
        });
    }

    /// Number of live entries (after the last purge).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(v: u64) -> Zatoshis {
        Zatoshis::from_u64(v).unwrap()
    }

    #[test]
    fn key_changes_with_every_field() {
        let base = IdempotencyKey::compute("a", z(1), Some("m"), "inv");
        assert_ne!(base, IdempotencyKey::compute("b", z(1), Some("m"), "inv"));
        assert_ne!(base, IdempotencyKey::compute("a", z(2), Some("m"), "inv"));
        assert_ne!(base, IdempotencyKey::compute("a", z(1), Some("n"), "inv"));
        assert_ne!(base, IdempotencyKey::compute("a", z(1), None, "inv"));
        assert_ne!(base, IdempotencyKey::compute("a", z(1), Some("m"), "inv2"));
        assert_eq!(base, IdempotencyKey::compute("a", z(1), Some("m"), "inv"));
    }

    #[test]
    fn key_is_not_ambiguous_across_field_boundaries() {
        // Without length prefixes, ("ab", "c") and ("a", "bc") could collide.
        let k1 = IdempotencyKey::compute("ab", z(1), Some("c"), "x");
        let k2 = IdempotencyKey::compute("a", z(1), Some("bc"), "x");
        assert_ne!(k1, k2);
        // An empty memo is different from no memo.
        assert_ne!(
            IdempotencyKey::compute("a", z(1), Some(""), "x"),
            IdempotencyKey::compute("a", z(1), None, "x")
        );
    }

    #[test]
    fn duplicate_inside_ttl_and_fresh_after() {
        let mut s = IdempotencyStore::new(100, 10);
        let k = IdempotencyKey::compute("a", z(1), None, "inv");
        assert_eq!(s.check(&k, 1_000), Lookup::Fresh);
        s.record(k, 1_000, Verdict::AutoApprove);
        assert!(matches!(s.check(&k, 1_099), Lookup::Duplicate(_)));
        assert_eq!(s.check(&k, 1_100), Lookup::Fresh);
    }

    #[test]
    fn full_store_refuses_instead_of_evicting() {
        let mut s = IdempotencyStore::new(1_000, 2);
        for i in 0..2u64 {
            let k = IdempotencyKey::compute("a", z(i), None, "inv");
            s.record(k, 10, Verdict::Reject);
        }
        let k = IdempotencyKey::compute("a", z(99), None, "inv");
        assert_eq!(s.check(&k, 11), Lookup::Full);
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn record_never_overwrites_first_verdict() {
        let mut s = IdempotencyStore::new(1_000, 10);
        let k = IdempotencyKey::compute("a", z(1), None, "inv");
        s.record(k, 10, Verdict::Reject);
        s.record(k, 11, Verdict::AutoApprove);
        match s.check(&k, 12) {
            Lookup::Duplicate(seen) => assert_eq!(seen.verdict, Verdict::Reject),
            other => panic!("unexpected {other:?}"),
        }
    }
}
