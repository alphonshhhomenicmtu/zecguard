//! Policy files: loading and strict validation.
//!
//! A policy that fails any check is refused, and the guard does not start.
//! There is no default policy and no "allow all" fallback.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::address::{AddressError, Network, ShieldedAddress};
use crate::amount::Zatoshis;
use crate::text;

/// The only policy schema version this build understands.
pub const POLICY_VERSION: u32 = 1;

/// ZIP-317 minimum fee for a transaction (two grace actions at 5,000 zat).
pub const ZIP317_MIN_FEE_ZAT: u64 = 10_000;

/// Longest policy lifetime accepted from `now`: 366 days.
pub const MAX_POLICY_LIFETIME_SECS: u64 = 366 * 24 * 60 * 60;

/// Upper bound on allowlist size.
pub const MAX_ALLOWLIST: usize = 1_000;

/// Upper bound on the idempotency store.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 1_000_000;

/// Upper bound on the hold queue.
pub const MAX_PENDING_HOLDS: usize = 10_000;

/// The on-disk policy format (TOML or JSON). Unknown fields are refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// Schema version. Must equal [`POLICY_VERSION`].
    pub version: u32,
    /// Network every allowlisted address must belong to.
    pub network: Network,
    /// Unix time (seconds) after which the policy stops approving anything.
    pub expires_at: u64,
    /// Spend and rate caps.
    pub caps: Caps,
    /// Human-confirmation settings.
    pub confirm: Confirm,
    /// Retry protection.
    pub idempotency: Idempotency,
    /// Hold-queue limits.
    pub hold: Hold,
    /// Recipients the agent may pay. Exact match only.
    pub allow: Vec<AllowEntry>,
}

/// Spend and rate caps. Amounts are in zatoshis and include the fee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caps {
    /// Largest single payment (amount + fee).
    pub per_payment_zat: Zatoshis,
    /// Total over any rolling 60-minute window.
    pub hourly_zat: Zatoshis,
    /// Total over any rolling 24-hour window.
    pub daily_zat: Zatoshis,
    /// Payments allowed in any rolling 60-minute window.
    pub max_payments_per_hour: u32,
    /// Payments allowed in any rolling 24-hour window.
    pub max_payments_per_day: u32,
    /// Proposals of any outcome allowed per rolling hour (velocity breaker).
    pub max_proposals_per_hour: u32,
    /// Highest fee the agent may attach to one payment.
    pub max_fee_zat: Zatoshis,
}

/// Human-confirmation settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirm {
    /// Payments whose amount + fee is strictly greater than this are held.
    pub above_zat: Zatoshis,
}

/// Retry protection settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Idempotency {
    /// How long a proposal fingerprint is remembered.
    pub ttl_secs: u64,
    /// Capacity of the store. When full, new proposals are rejected.
    pub max_entries: usize,
}

/// Hold-queue settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    /// How long a held proposal waits for confirmation before it expires.
    pub ttl_secs: u64,
    /// Capacity of the queue. When full, new holds become rejections.
    pub max_pending: usize,
}

/// One allowlisted recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowEntry {
    /// Human-readable name shown in holds and audit output.
    pub label: String,
    /// The full encoded shielded address.
    pub address: String,
}

/// Why a policy was refused.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The file could not be read.
    #[error("cannot read policy file: {0}")]
    Io(#[from] std::io::Error),
    /// The file extension is neither `.toml` nor `.json`.
    #[error("policy file must end in .toml or .json")]
    UnknownFormat,
    /// TOML syntax or schema error (includes unknown fields and bad amounts).
    #[error("invalid TOML policy: {0}")]
    Toml(#[from] toml::de::Error),
    /// JSON syntax or schema error (includes unknown fields and bad amounts).
    #[error("invalid JSON policy: {0}")]
    Json(#[from] serde_json::Error),
    /// The policy text contains spending-key material. ZecGuard never accepts keys.
    #[error("policy contains spending-key material; ZecGuard never accepts spending keys")]
    SpendingKeyMaterial,
    /// Unsupported schema version.
    #[error("unsupported policy version {0} (expected {POLICY_VERSION})")]
    Version(u32),
    /// A cap or limit is zero.
    #[error("`{0}` must be greater than zero")]
    Zero(&'static str),
    /// Two caps contradict each other.
    #[error("inconsistent limits: {0}")]
    Inconsistent(&'static str),
    /// A value is outside its allowed range.
    #[error("`{0}` is out of range")]
    OutOfRange(&'static str),
    /// The policy has already expired, or expires unreasonably far ahead.
    #[error("policy expiry is invalid: {0}")]
    Expiry(&'static str),
    /// The allowlist is empty.
    #[error("allowlist is empty; an empty allowlist would make the guard useless")]
    EmptyAllowlist,
    /// An allowlisted address failed validation.
    #[error("allowlist entry `{label}`: {source}")]
    BadAddress {
        /// Entry label.
        label: String,
        /// Underlying error.
        source: AddressError,
    },
    /// An allowlisted address is for the wrong network.
    #[error("allowlist entry `{0}` is for the wrong network")]
    WrongNetwork(String),
    /// The same address appears twice.
    #[error("allowlist entry `{0}` duplicates another entry")]
    DuplicateAddress(String),
    /// A label is empty, too long, or contains hidden characters.
    #[error("allowlist label is invalid: {0:?}")]
    BadLabel(String),
}

/// A policy that passed every check. The only way to build one is
/// [`Policy::validate`] or one of the loaders.
#[derive(Clone, Debug)]
pub struct Policy {
    doc: PolicyDocument,
    allow: HashSet<String>,
}

impl Policy {
    /// Loads a `.toml` or `.json` file and validates it against `now`.
    pub fn load(path: &Path, now: u64) -> Result<Policy, PolicyError> {
        let raw = std::fs::read_to_string(path)?;
        match path.extension().and_then(|e| e.to_str()) {
            Some("toml") => Policy::from_toml_str(&raw, now),
            Some("json") => Policy::from_json_str(&raw, now),
            _ => Err(PolicyError::UnknownFormat),
        }
    }

    /// Parses and validates TOML.
    pub fn from_toml_str(raw: &str, now: u64) -> Result<Policy, PolicyError> {
        refuse_key_material(raw)?;
        Policy::validate(toml::from_str(raw)?, now)
    }

    /// Parses and validates JSON.
    pub fn from_json_str(raw: &str, now: u64) -> Result<Policy, PolicyError> {
        refuse_key_material(raw)?;
        Policy::validate(serde_json::from_str(raw)?, now)
    }

    /// Validates a parsed document.
    pub fn validate(doc: PolicyDocument, now: u64) -> Result<Policy, PolicyError> {
        if doc.version != POLICY_VERSION {
            return Err(PolicyError::Version(doc.version));
        }

        if doc.expires_at <= now {
            return Err(PolicyError::Expiry("policy has already expired"));
        }
        let latest = now
            .checked_add(MAX_POLICY_LIFETIME_SECS)
            .ok_or(PolicyError::Expiry("clock value out of range"))?;
        if doc.expires_at > latest {
            return Err(PolicyError::Expiry("policy lifetime exceeds 366 days"));
        }

        let c = &doc.caps;
        let nonzero = [
            ("caps.per_payment_zat", c.per_payment_zat.is_zero()),
            ("caps.hourly_zat", c.hourly_zat.is_zero()),
            ("caps.daily_zat", c.daily_zat.is_zero()),
            ("caps.max_payments_per_hour", c.max_payments_per_hour == 0),
            ("caps.max_payments_per_day", c.max_payments_per_day == 0),
            ("caps.max_proposals_per_hour", c.max_proposals_per_hour == 0),
            ("caps.max_fee_zat", c.max_fee_zat.is_zero()),
            ("idempotency.ttl_secs", doc.idempotency.ttl_secs == 0),
            ("idempotency.max_entries", doc.idempotency.max_entries == 0),
            ("hold.ttl_secs", doc.hold.ttl_secs == 0),
            ("hold.max_pending", doc.hold.max_pending == 0),
        ];
        if let Some((name, _)) = nonzero.iter().find(|(_, z)| *z) {
            return Err(PolicyError::Zero(name));
        }

        if c.per_payment_zat > c.hourly_zat {
            return Err(PolicyError::Inconsistent(
                "caps.per_payment_zat is larger than caps.hourly_zat",
            ));
        }
        if c.hourly_zat > c.daily_zat {
            return Err(PolicyError::Inconsistent(
                "caps.hourly_zat is larger than caps.daily_zat",
            ));
        }
        if c.max_payments_per_hour > c.max_payments_per_day {
            return Err(PolicyError::Inconsistent(
                "caps.max_payments_per_hour is larger than caps.max_payments_per_day",
            ));
        }
        if c.max_proposals_per_hour < c.max_payments_per_hour {
            return Err(PolicyError::Inconsistent(
                "caps.max_proposals_per_hour is smaller than caps.max_payments_per_hour",
            ));
        }
        if c.max_fee_zat.into_u64() < ZIP317_MIN_FEE_ZAT {
            return Err(PolicyError::Inconsistent(
                "caps.max_fee_zat is below the ZIP-317 minimum fee, so no payment could pass",
            ));
        }
        if c.max_fee_zat >= c.per_payment_zat {
            return Err(PolicyError::Inconsistent(
                "caps.max_fee_zat must be smaller than caps.per_payment_zat",
            ));
        }
        if doc.confirm.above_zat >= c.per_payment_zat {
            return Err(PolicyError::Inconsistent(
                "confirm.above_zat must be below caps.per_payment_zat, or no payment would ever be held",
            ));
        }
        if doc.idempotency.max_entries > MAX_IDEMPOTENCY_ENTRIES {
            return Err(PolicyError::OutOfRange("idempotency.max_entries"));
        }
        if doc.hold.max_pending > MAX_PENDING_HOLDS {
            return Err(PolicyError::OutOfRange("hold.max_pending"));
        }
        if doc.idempotency.ttl_secs > MAX_POLICY_LIFETIME_SECS {
            return Err(PolicyError::OutOfRange("idempotency.ttl_secs"));
        }
        if doc.hold.ttl_secs > MAX_POLICY_LIFETIME_SECS {
            return Err(PolicyError::OutOfRange("hold.ttl_secs"));
        }
        // A hold must never outlive its idempotency fingerprint. Otherwise the
        // agent could wait out the fingerprint while the hold is still
        // pending, resubmit the same payment, and get it approved (or held a
        // second time) while the first hold is still confirmable.
        if doc.hold.ttl_secs > doc.idempotency.ttl_secs {
            return Err(PolicyError::Inconsistent(
                "hold.ttl_secs must not exceed idempotency.ttl_secs",
            ));
        }

        if doc.allow.is_empty() {
            return Err(PolicyError::EmptyAllowlist);
        }
        if doc.allow.len() > MAX_ALLOWLIST {
            return Err(PolicyError::OutOfRange("allow"));
        }
        let mut allow = HashSet::with_capacity(doc.allow.len());
        for entry in &doc.allow {
            if entry.label.is_empty()
                || entry.label.len() > 64
                || text::check_well_formed(&entry.label, 64).is_err()
                || entry.label.contains('\n')
            {
                return Err(PolicyError::BadLabel(entry.label.clone()));
            }
            let addr = ShieldedAddress::parse(&entry.address).map_err(|source| {
                PolicyError::BadAddress {
                    label: entry.label.clone(),
                    source,
                }
            })?;
            if addr.network() != doc.network {
                return Err(PolicyError::WrongNetwork(entry.label.clone()));
            }
            if !allow.insert(addr.as_str().to_owned()) {
                return Err(PolicyError::DuplicateAddress(entry.label.clone()));
            }
        }

        Ok(Policy { doc, allow })
    }

    /// The validated document.
    pub fn document(&self) -> &PolicyDocument {
        &self.doc
    }

    /// Exact-match allowlist lookup.
    pub fn is_allowed(&self, address: &ShieldedAddress) -> bool {
        self.allow.contains(address.as_str())
    }

    /// Label for an allowlisted address.
    pub fn label_for(&self, address: &ShieldedAddress) -> Option<&str> {
        self.doc
            .allow
            .iter()
            .find(|e| e.address == address.as_str())
            .map(|e| e.label.as_str())
    }
}

fn refuse_key_material(raw: &str) -> Result<(), PolicyError> {
    let lower = raw.to_lowercase();
    let markers = [
        "secret-extended-key-",
        "secret-spending-key-",
        "secret-orchard-sk",
        "uskmain",
        "usktest",
        "xprv",
        "tprv",
        "seed_phrase",
        "mnemonic",
        "spending_key",
    ];
    if markers.iter().any(|m| lower.contains(m)) {
        Err(PolicyError::SpendingKeyMaterial)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::testing::{sapling_main, sapling_test, unified_test};

    const NOW: u64 = 1_800_000_000;

    fn good_toml() -> String {
        format!(
            r#"
version = 1
network = "test"
expires_at = {exp}

[caps]
per_payment_zat = 10_000_000
hourly_zat = 20_000_000
daily_zat = 50_000_000
max_payments_per_hour = 5
max_payments_per_day = 20
max_proposals_per_hour = 30
max_fee_zat = 50_000

[confirm]
above_zat = 5_000_000

[idempotency]
ttl_secs = 86_400
max_entries = 10_000

[hold]
ttl_secs = 3_600
max_pending = 50

[[allow]]
label = "inference-api"
address = "{a}"

[[allow]]
label = "gpu-rental"
address = "{b}"
"#,
            exp = NOW + 30 * 86_400,
            a = unified_test(1),
            b = sapling_test(2),
        )
    }

    fn with(edit: impl FnOnce(&mut PolicyDocument)) -> Result<Policy, PolicyError> {
        let mut doc: PolicyDocument = toml::from_str(&good_toml()).unwrap();
        edit(&mut doc);
        Policy::validate(doc, NOW)
    }

    #[test]
    fn good_policy_loads_from_toml_and_json() {
        let p = Policy::from_toml_str(&good_toml(), NOW).unwrap();
        let json = serde_json::to_string(p.document()).unwrap();
        let q = Policy::from_json_str(&json, NOW).unwrap();
        assert_eq!(p.document(), q.document());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let bad = good_toml().replace("[confirm]", "[confirm]\nallow_all = true");
        assert!(matches!(
            Policy::from_toml_str(&bad, NOW),
            Err(PolicyError::Toml(_))
        ));
    }

    #[test]
    fn zero_caps_are_refused() {
        assert!(matches!(
            with(|d| d.caps.daily_zat = Zatoshis::ZERO),
            Err(PolicyError::Zero("caps.daily_zat"))
        ));
        assert!(matches!(
            with(|d| d.caps.max_proposals_per_hour = 0),
            Err(PolicyError::Zero("caps.max_proposals_per_hour"))
        ));
        assert!(matches!(
            with(|d| d.idempotency.max_entries = 0),
            Err(PolicyError::Zero("idempotency.max_entries"))
        ));
    }

    #[test]
    fn inconsistent_caps_are_refused() {
        let z = |v| Zatoshis::from_u64(v).unwrap();
        assert!(matches!(
            with(|d| d.caps.per_payment_zat = z(30_000_000)),
            Err(PolicyError::Inconsistent(_))
        ));
        assert!(matches!(
            with(|d| d.caps.hourly_zat = z(60_000_000)),
            Err(PolicyError::Inconsistent(_))
        ));
        assert!(matches!(
            with(|d| d.caps.max_payments_per_hour = 21),
            Err(PolicyError::Inconsistent(_))
        ));
        assert!(matches!(
            with(|d| d.caps.max_fee_zat = z(5_000)),
            Err(PolicyError::Inconsistent(_))
        ));
        assert!(matches!(
            with(|d| d.confirm.above_zat = z(10_000_000)),
            Err(PolicyError::Inconsistent(_))
        ));
    }

    #[test]
    fn hold_ttl_longer_than_idempotency_ttl_is_refused() {
        assert!(matches!(
            with(|d| {
                d.idempotency.ttl_secs = 600;
                d.hold.ttl_secs = 3_600;
            }),
            Err(PolicyError::Inconsistent(_))
        ));
        // Equal TTLs are fine.
        assert!(with(|d| {
            d.idempotency.ttl_secs = 3_600;
            d.hold.ttl_secs = 3_600;
        })
        .is_ok());
    }

    #[test]
    fn caps_above_max_money_fail_to_parse() {
        let bad = good_toml().replace("daily_zat = 50_000_000", "daily_zat = 18446744073709551615");
        assert!(matches!(
            Policy::from_toml_str(&bad, NOW),
            Err(PolicyError::Toml(_))
        ));
        let negative = good_toml().replace("daily_zat = 50_000_000", "daily_zat = -1");
        assert!(Policy::from_toml_str(&negative, NOW).is_err());
    }

    #[test]
    fn expiry_is_enforced() {
        assert!(matches!(
            with(|d| d.expires_at = NOW),
            Err(PolicyError::Expiry(_))
        ));
        assert!(matches!(
            with(|d| d.expires_at = NOW + MAX_POLICY_LIFETIME_SECS + 1),
            Err(PolicyError::Expiry(_))
        ));
        assert!(matches!(
            with(|d| d.expires_at = u64::MAX),
            Err(PolicyError::Expiry(_))
        ));
    }

    #[test]
    fn allowlist_problems_are_refused() {
        assert!(matches!(
            with(|d| d.allow.clear()),
            Err(PolicyError::EmptyAllowlist)
        ));
        assert!(matches!(
            with(|d| d.allow[0].address = sapling_main(1)),
            Err(PolicyError::WrongNetwork(_))
        ));
        assert!(matches!(
            with(|d| d.allow[1].address = d.allow[0].address.clone()),
            Err(PolicyError::DuplicateAddress(_))
        ));
        assert!(matches!(
            with(|d| d.allow[0].address = "tmEZhbWHTpdKMw5it8YDspUXSMGQyhwovpU".into()),
            Err(PolicyError::BadAddress {
                source: AddressError::Transparent,
                ..
            })
        ));
        assert!(matches!(
            with(|d| d.allow[0].label = "api\u{202e}".into()),
            Err(PolicyError::BadLabel(_))
        ));
    }

    #[test]
    fn spending_keys_in_policy_are_refused() {
        let bad = good_toml().replace(
            "label = \"gpu-rental\"",
            "label = \"secret-extended-key-test1qqqqqq\"",
        );
        assert!(matches!(
            Policy::from_toml_str(&bad, NOW),
            Err(PolicyError::SpendingKeyMaterial)
        ));
    }

    #[test]
    fn wrong_version_is_refused() {
        assert!(matches!(
            with(|d| d.version = 2),
            Err(PolicyError::Version(2))
        ));
    }
}
