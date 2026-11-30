//! Property tests for amount arithmetic, cap enforcement, parsers and the
//! audit chain.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, missing_docs)]

use std::path::PathBuf;

use proptest::prelude::*;
use zecguard_policy::address::testing::{sapling_test, unified_test};
use zecguard_policy::audit::{self, AuditChain, Record};
use zecguard_policy::{
    zip321, Engine, Policy, Proposal, ShieldedAddress, Verdict, Zatoshis, MAX_MONEY,
};

const NOW: u64 = 1_800_000_000;

fn engine() -> Engine {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy.toml");
    Engine::new(Policy::load(&path, NOW).unwrap())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// checked_add agrees with wide integer math and never exceeds MAX_MONEY.
    #[test]
    fn checked_add_matches_u128(a in any::<u64>(), b in any::<u64>()) {
        let (Ok(za), Ok(zb)) = (Zatoshis::from_u64(a), Zatoshis::from_u64(b)) else {
            prop_assert!(a > MAX_MONEY || b > MAX_MONEY);
            return Ok(());
        };
        let wide = u128::from(a) + u128::from(b);
        match za.checked_add(zb) {
            Ok(s) => {
                prop_assert_eq!(u128::from(s.into_u64()), wide);
                prop_assert!(s.into_u64() <= MAX_MONEY);
            }
            Err(_) => prop_assert!(wide > u128::from(MAX_MONEY)),
        }
    }

    /// Decimal parsing round-trips through Display for every valid amount.
    #[test]
    fn parse_zec_round_trips(v in 0u64..=MAX_MONEY) {
        let z = Zatoshis::from_u64(v).unwrap();
        let shown = z.to_string();
        let decimal = shown.trim_end_matches(" ZEC");
        prop_assert_eq!(Zatoshis::parse_zec(decimal).unwrap(), z);
    }

    /// The amount parser never panics on arbitrary text.
    #[test]
    fn parse_zec_never_panics(s in "\\PC{0,40}") {
        let _ = Zatoshis::parse_zec(&s);
    }

    /// The ZIP-321 parser never panics on arbitrary text.
    #[test]
    fn zip321_never_panics(s in "zcash:\\PC{0,200}") {
        let _ = zip321::parse(&s);
    }

    /// The address parser never panics, and never accepts a mutated address.
    #[test]
    fn single_char_mutation_never_validates(seed in any::<u8>(), pos in 0usize..200, c in "[qpzry9x8gf2tvdw0s3jn54khce6mua7l]") {
        let good = unified_test(seed);
        let sep = good.find('1').unwrap() + 1;
        let idx = sep + pos % (good.len() - sep);
        let mut bytes = good.clone().into_bytes();
        let new = c.as_bytes()[0];
        prop_assume!(bytes[idx] != new);
        bytes[idx] = new;
        let mutated = String::from_utf8(bytes).unwrap();
        prop_assert!(ShieldedAddress::parse(&mutated).is_err());
    }

    /// No sequence of proposals can push approved + held spend past the
    /// hourly or daily caps, and nothing above the per-payment cap passes.
    #[test]
    fn caps_hold_under_random_traffic(
        steps in prop::collection::vec((0u64..15_000_000, 0u64..400, 0u8..4, any::<bool>()), 1..120)
    ) {
        let mut e = engine();
        let doc = e.policy().document().clone();
        let mut t = NOW;
        let mut passed: Vec<(u64, u64)> = Vec::new();
        for (i, (amount, dt, who, dup)) in steps.into_iter().enumerate() {
            t += dt;
            let recipient = match who { 0 => unified_test(1), 1 => sapling_test(1), 2 => unified_test(2), _ => sapling_test(9) };
            let invoice = if dup { "same".to_owned() } else { format!("inv-{i}") };
            let p = Proposal {
                recipient,
                amount_zat: Zatoshis::from_u64(amount).unwrap(),
                fee_zat: Zatoshis::from_u64(10_000).unwrap(),
                memo: None,
                invoice_id: invoice,
                context: vec![],
            };
            let r = e.evaluate(&p, t);
            if r.verdict != Verdict::Reject {
                let total = r.total_zat.unwrap();
                prop_assert!(total <= doc.caps.per_payment_zat.into_u64());
            }
            if r.verdict == Verdict::AutoApprove {
                let total = r.total_zat.unwrap();
                prop_assert!(total <= doc.confirm.above_zat.into_u64());
                passed.push((t, total));
            }
            // Committed spend = auto-approvals + holds still waiting (they
            // reserve budget). Expired holds were never paid and free it.
            let pending: Vec<(u64, u64)> = e.pending().map(|(_, h)| (h.held_at, h.total.into_u64())).collect();
            let committed = passed.iter().chain(pending.iter());
            let hour: u64 = committed.clone().filter(|(at, _)| at + 3_600 > t).map(|(_, v)| v).sum();
            let day: u64 = committed.filter(|(at, _)| at + 86_400 > t).map(|(_, v)| v).sum();
            prop_assert!(hour <= doc.caps.hourly_zat.into_u64());
            prop_assert!(day <= doc.caps.daily_zat.into_u64());
        }
    }

    /// Changing any single byte of a verified audit log breaks verification.
    #[test]
    fn audit_log_detects_any_byte_flip(n in 1u64..6, pos in any::<usize>(), flip in 1u8..=255) {
        let mut chain = AuditChain::new(Vec::new());
        for i in 0..n {
            chain.append(NOW + i, Record { verdict: Some("reject".into()), amount_zat: Some(i), ..Record::default() }).unwrap();
        }
        let head = chain.head().to_owned();
        let mut buf = Vec::new();
        {
            let mut c2 = AuditChain::new(&mut buf);
            for i in 0..n {
                c2.append(NOW + i, Record { verdict: Some("reject".into()), amount_zat: Some(i), ..Record::default() }).unwrap();
            }
        }
        prop_assert!(audit::verify(&buf[..], Some(&head)).is_ok());
        let idx = pos % buf.len();
        buf[idx] ^= flip;
        prop_assert!(audit::verify(&buf[..], Some(&head)).is_err());
    }
}
