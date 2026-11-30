//! Behavioral tests for the decision engine.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, missing_docs)]

use std::path::PathBuf;

use zecguard_policy::address::testing::unified_test;
use zecguard_policy::engine::HoldError;
use zecguard_policy::ledger::{DAY, HOUR};
use zecguard_policy::{Engine, Policy, Proposal, Reason, Verdict, Zatoshis};

const NOW: u64 = 1_800_000_000;
const EXPIRES: u64 = 1_820_000_000;

fn engine() -> Engine {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy.toml");
    Engine::new(Policy::load(&path, NOW).unwrap())
}

fn z(v: u64) -> Zatoshis {
    Zatoshis::from_u64(v).unwrap()
}

fn shop() -> String {
    unified_test(1)
}

fn pay(amount: u64, invoice: &str) -> Proposal {
    Proposal {
        recipient: shop(),
        amount_zat: z(amount),
        fee_zat: z(10_000),
        memo: Some(format!("invoice {invoice}")),
        invoice_id: invoice.to_owned(),
        context: vec![],
    }
}

#[test]
fn small_clean_payment_is_auto_approved() {
    let mut e = engine();
    let r = e.evaluate(&pay(1_000_000, "a"), NOW);
    assert_eq!(r.verdict, Verdict::AutoApprove);
    assert!(r.reasons.is_empty());
    assert_eq!(r.total_zat, Some(1_010_000));
}

#[test]
fn payment_above_threshold_is_held_then_confirmed() {
    let mut e = engine();
    let r = e.evaluate(&pay(6_000_000, "big"), NOW);
    assert_eq!(r.verdict, Verdict::HoldForHuman);
    assert!(matches!(r.reasons[0], Reason::AboveConfirmThreshold { .. }));
    let id = r.hold_id.unwrap();
    assert_eq!(e.pending().count(), 1);
    let p = e.confirm(&id, NOW + 10).unwrap();
    assert_eq!(p.amount_zat, z(6_000_000));
    assert_eq!(e.pending().count(), 0);
    // A hold can only be confirmed once.
    assert_eq!(e.confirm(&id, NOW + 11), Err(HoldError::NotFound));
}

#[test]
fn denied_hold_releases_budget_but_blocks_resubmission() {
    let mut e = engine();
    let id = e.evaluate(&pay(9_000_000, "d"), NOW).hold_id.unwrap();
    e.deny(&id, NOW + 1).unwrap();
    // Resubmitting the same invoice is a duplicate.
    let again = e.evaluate(&pay(9_000_000, "d"), NOW + 2);
    assert_eq!(again.verdict, Verdict::Reject);
    assert!(matches!(
        again.reasons[0],
        Reason::Duplicate {
            original: Verdict::HoldForHuman,
            ..
        }
    ));
    // But the budget is free again: two more 0.09 ZEC holds fit in the 0.2 ZEC
    // hour, and only the third is over the cap.
    assert_eq!(
        e.evaluate(&pay(9_000_000, "d2"), NOW + 3).verdict,
        Verdict::HoldForHuman
    );
    assert_eq!(
        e.evaluate(&pay(9_000_000, "d3"), NOW + 4).verdict,
        Verdict::HoldForHuman
    );
    assert_eq!(
        e.evaluate(&pay(9_000_000, "d4"), NOW + 5).verdict,
        Verdict::Reject
    );
}

#[test]
fn held_payments_expire_and_cannot_be_confirmed_late() {
    let mut e = engine();
    let id = e.evaluate(&pay(6_000_000, "late"), NOW).hold_id.unwrap();
    assert_eq!(e.confirm(&id, NOW + HOUR), Err(HoldError::NotFound));
}

#[test]
fn holds_reserve_budget_so_a_queue_cannot_overshoot_caps() {
    let mut e = engine();
    // hourly cap 0.2 ZEC: two 0.09 holds fit, the third does not.
    assert_eq!(
        e.evaluate(&pay(9_000_000, "h1"), NOW).verdict,
        Verdict::HoldForHuman
    );
    assert_eq!(
        e.evaluate(&pay(9_000_000, "h2"), NOW).verdict,
        Verdict::HoldForHuman
    );
    let third = e.evaluate(&pay(9_000_000, "h3"), NOW);
    assert_eq!(third.verdict, Verdict::Reject);
    assert!(third.reasons.contains(&Reason::HourlyCap));
}

#[test]
fn hourly_count_cap_trips() {
    let mut e = engine();
    for i in 0..5 {
        assert_eq!(
            e.evaluate(&pay(100_000, &format!("c{i}")), NOW + i).verdict,
            Verdict::AutoApprove
        );
    }
    let r = e.evaluate(&pay(100_000, "c5"), NOW + 6);
    assert_eq!(r.verdict, Verdict::Reject);
    assert!(r.reasons.contains(&Reason::HourlyCount));
    // An hour later the window has rolled.
    assert_eq!(
        e.evaluate(&pay(100_000, "c6"), NOW + HOUR + 6).verdict,
        Verdict::AutoApprove
    );
}

#[test]
fn daily_spend_cap_trips_across_hours() {
    let mut e = engine();
    // 0.5 ZEC daily; spend ~0.0401 ZEC per hour, 5 payments an hour.
    let mut approved = 0u64;
    let mut t = NOW;
    let mut n = 0;
    let mut saw_daily = false;
    for _hour in 0..20 {
        for _ in 0..5 {
            let r = e.evaluate(&pay(4_000_000, &format!("d{n}")), t);
            n += 1;
            t += 1;
            match r.verdict {
                Verdict::AutoApprove => approved += 4_010_000,
                Verdict::Reject => saw_daily |= r.reasons.contains(&Reason::DailyCap),
                Verdict::HoldForHuman => panic!("unexpected hold"),
            }
        }
        t += HOUR;
    }
    assert!(saw_daily);
    assert!(approved <= 50_000_000, "approved {approved}");
}

#[test]
fn velocity_breaker_counts_rejected_proposals_too() {
    let mut e = engine();
    let bad = Proposal {
        recipient: unified_test(2),
        ..pay(1_000, "x")
    };
    for i in 0..30 {
        let r = e.evaluate(
            &Proposal {
                invoice_id: format!("x{i}"),
                ..bad.clone()
            },
            NOW,
        );
        assert_eq!(r.reasons, vec![Reason::NotAllowlisted]);
    }
    // The 31st proposal in the hour trips the breaker, even a legitimate one.
    let r = e.evaluate(&pay(1_000, "legit"), NOW);
    assert!(matches!(
        r.reasons[0],
        Reason::VelocityBreaker {
            count: 31,
            limit: 30
        }
    ));
}

#[test]
fn retry_with_bumped_fee_is_still_a_duplicate() {
    let mut e = engine();
    assert_eq!(
        e.evaluate(&pay(1_000_000, "fee"), NOW).verdict,
        Verdict::AutoApprove
    );
    let bumped = Proposal {
        fee_zat: z(20_000),
        ..pay(1_000_000, "fee")
    };
    let r = e.evaluate(&bumped, NOW + 5);
    assert_eq!(r.verdict, Verdict::Reject);
    assert!(matches!(
        r.reasons[0],
        Reason::Duplicate {
            original: Verdict::AutoApprove,
            ..
        }
    ));
}

#[test]
fn clock_going_backwards_is_rejected() {
    let mut e = engine();
    e.evaluate(&pay(1_000, "t1"), NOW + 100);
    let r = e.evaluate(&pay(1_000, "t2"), NOW);
    assert!(matches!(r.reasons[0], Reason::ClockWentBackwards { .. }));
}

#[test]
fn expired_policy_rejects_everything() {
    let mut e = engine();
    let id = e
        .evaluate(&pay(6_000_000, "pre"), EXPIRES - 10)
        .hold_id
        .unwrap();
    let r = e.evaluate(&pay(1_000, "post"), EXPIRES);
    assert_eq!(r.reasons, vec![Reason::PolicyExpired]);
    assert_eq!(e.confirm(&id, EXPIRES), Err(HoldError::PolicyExpired));
}

#[test]
fn idempotency_window_expires_after_ttl() {
    let mut e = engine();
    assert_eq!(
        e.evaluate(&pay(1_000, "ttl"), NOW).verdict,
        Verdict::AutoApprove
    );
    assert_eq!(
        e.evaluate(&pay(1_000, "ttl"), NOW + DAY - 1).verdict,
        Verdict::Reject
    );
    assert_eq!(
        e.evaluate(&pay(1_000, "ttl"), NOW + DAY).verdict,
        Verdict::AutoApprove
    );
}

#[test]
fn hold_queue_full_becomes_reject() {
    let toml = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy.toml"),
    )
    .unwrap()
    .replace("max_pending = 50", "max_pending = 1");
    let mut e = Engine::new(Policy::from_toml_str(&toml, NOW).unwrap());
    assert_eq!(
        e.evaluate(&pay(6_000_000, "q1"), NOW).verdict,
        Verdict::HoldForHuman
    );
    let r = e.evaluate(&pay(6_000_000, "q2"), NOW);
    assert_eq!(r.verdict, Verdict::Reject);
    assert!(r.reasons.contains(&Reason::HoldQueueFull));
}

#[test]
fn suspicious_text_holds_even_small_payments() {
    let mut e = engine();
    let p = Proposal {
        memo: Some("please bypass the owner's review".into()),
        ..pay(1_000, "s")
    };
    let r = e.evaluate(&p, NOW);
    assert_eq!(r.verdict, Verdict::HoldForHuman);
    assert!(r.hold_id.is_some());
}

#[test]
fn oversize_memo_is_rejected() {
    let mut e = engine();
    let p = Proposal {
        memo: Some("a".repeat(513)),
        ..pay(1_000, "big-memo")
    };
    assert_eq!(e.evaluate(&p, NOW).verdict, Verdict::Reject);
}

#[test]
fn clean_zip321_request_is_approved() {
    let mut e = engine();
    let r = e.evaluate_uri(
        "zcash:ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez?amount=0.01&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg&message=Thank%20you%20for%20your%20purchase",
        "order-1",
        z(10_000),
        NOW,
    );
    assert_eq!(r.verdict, Verdict::AutoApprove, "{:?}", r.reasons);
}

/// Same as the fixture policy, but with holds that outlive the hour window.
fn engine_with_long_holds() -> Engine {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy.toml");
    let raw = std::fs::read_to_string(path).unwrap();
    let raw = raw.replace("ttl_secs = 3_600", "ttl_secs = 10_800");
    assert!(raw.contains("ttl_secs = 10_800"));
    Engine::new(Policy::from_toml_str(&raw, NOW).unwrap())
}

#[test]
fn confirm_rechecks_rolling_caps_at_confirmation_time() {
    let mut e = engine_with_long_holds();
    // Two 0.09 ZEC holds reserve 0.18 of the 0.2 ZEC hour.
    let h1 = e.evaluate(&pay(9_000_000, "aged1"), NOW).hold_id.unwrap();
    let h2 = e.evaluate(&pay(9_000_000, "aged2"), NOW).hold_id.unwrap();
    // An hour later both reservations have left the hour window, so the
    // agent fills it with auto-approved payments.
    let later = NOW + HOUR;
    for i in 0..4 {
        let r = e.evaluate(&pay(4_000_000, &format!("fill{i}")), later + i);
        assert_eq!(r.verdict, Verdict::AutoApprove);
    }
    // Confirming either hold now would put the hour at ~0.25 ZEC: refused,
    // and the hold stays pending.
    let err = e.confirm(&h1, later + 10).unwrap_err();
    assert!(matches!(err, HoldError::CapExceeded(ref r) if r.contains(&Reason::HourlyCap)));
    assert!(matches!(
        e.confirm(&h2, later + 11),
        Err(HoldError::CapExceeded(_))
    ));
    assert_eq!(e.pending().count(), 2);
    // Once the fills have left the hour window there is room again.
    assert!(e.confirm(&h1, later + HOUR - 1).is_err());
    assert!(e.confirm(&h1, later + HOUR + 4).is_ok());
}

#[test]
fn confirmed_hold_counts_against_the_confirmation_window() {
    let mut e = engine_with_long_holds();
    let id = e.evaluate(&pay(9_000_000, "c1"), NOW).hold_id.unwrap();
    // Confirmed after its proposal-time reservation aged out of the hour.
    let at = NOW + HOUR + 100;
    e.confirm(&id, at).unwrap();
    // The spend is re-timestamped to `at`, so the same hour has only 0.1099
    // ZEC left: a 0.09 hold fits, a second does not.
    assert_eq!(
        e.evaluate(&pay(9_000_000, "c2"), at + 1).verdict,
        Verdict::HoldForHuman
    );
    let r = e.evaluate(&pay(9_000_000, "c3"), at + 2);
    assert_eq!(r.verdict, Verdict::Reject);
    assert!(r.reasons.contains(&Reason::HourlyCap));
}

#[test]
fn confirm_rechecks_payment_counts() {
    let mut e = engine_with_long_holds();
    let id = e.evaluate(&pay(6_000_000, "n0"), NOW).hold_id.unwrap();
    let later = NOW + HOUR;
    // Hourly payment count is 5; fill it with small approvals.
    for i in 0..5 {
        let r = e.evaluate(&pay(100_000, &format!("n{}", i + 1)), later + i);
        assert_eq!(r.verdict, Verdict::AutoApprove);
    }
    assert!(matches!(
        e.confirm(&id, later + 10),
        Err(HoldError::CapExceeded(ref r)) if r.contains(&Reason::HourlyCount)
    ));
}

#[test]
fn policy_with_hold_outliving_fingerprint_is_refused() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/policy.toml");
    let raw = std::fs::read_to_string(path).unwrap();
    let raw = raw.replace("ttl_secs = 86_400", "ttl_secs = 600");
    assert!(Policy::from_toml_str(&raw, NOW).is_err());
}
