//! # zecguard-policy
//!
//! A fail-closed spend-policy engine for AI agents that ask a user's own
//! Zcash wallet to make shielded payments.
//!
//! The engine sits between the agent and the wallet. The agent proposes a
//! payment; the engine answers [`Verdict::AutoApprove`],
//! [`Verdict::HoldForHuman`] or [`Verdict::Reject`]. Only an approval (or a
//! human confirmation of a hold) should ever reach the wallet's send call.
//!
//! The crate holds no keys. It never asks for, parses or stores spending
//! keys, and it refuses policies and payment text that contain them.
//!
//! This is the Milestone 1 preview for Zcash Community Grants issue #608.
//! See `THREAT_MODEL.md` for what it does and does not defend against.
//!
//! ```
//! use zecguard_policy::{Engine, Policy, Proposal, Verdict, Zatoshis};
//! use zecguard_policy::address::testing::unified_test;
//!
//! let now = 1_800_000_000;
//! let shop = unified_test(1);
//! let policy = Policy::from_toml_str(&format!(r#"
//!     version = 1
//!     network = "test"
//!     expires_at = {exp}
//!     [caps]
//!     per_payment_zat = 10_000_000
//!     hourly_zat = 20_000_000
//!     daily_zat = 50_000_000
//!     max_payments_per_hour = 5
//!     max_payments_per_day = 20
//!     max_proposals_per_hour = 30
//!     max_fee_zat = 50_000
//!     [confirm]
//!     above_zat = 5_000_000
//!     [idempotency]
//!     ttl_secs = 86_400
//!     max_entries = 10_000
//!     [hold]
//!     ttl_secs = 3_600
//!     max_pending = 50
//!     [[allow]]
//!     label = "inference-api"
//!     address = "{shop}"
//! "#, exp = now + 86_400), now)?;
//!
//! let mut engine = Engine::new(policy);
//! let proposal = Proposal {
//!     recipient: shop.clone(),
//!     amount_zat: Zatoshis::from_u64(1_000_000)?,
//!     fee_zat: Zatoshis::from_u64(10_000)?,
//!     memo: Some("invoice 41".into()),
//!     invoice_id: "inv-41".into(),
//!     context: vec![],
//! };
//! assert_eq!(engine.evaluate(&proposal, now).verdict, Verdict::AutoApprove);
//! // The agent times out and retries the same invoice. It is not paid twice.
//! assert_eq!(engine.evaluate(&proposal, now + 1).verdict, Verdict::Reject);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::unwrap_used,
        clippy::cast_possible_truncation
    )
)]

pub mod address;
pub mod amount;
pub mod audit;
pub mod engine;
mod hex;
pub mod idempotency;
pub mod ledger;
pub mod policy;
pub mod text;
pub mod zip321;

pub use address::{Network, ShieldedAddress};
pub use amount::{Zatoshis, COIN, MAX_MONEY};
pub use engine::{Engine, Evaluation, Proposal, Reason, Verdict};
pub use policy::{Policy, PolicyDocument, PolicyError};
