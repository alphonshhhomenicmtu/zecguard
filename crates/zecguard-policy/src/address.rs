//! Structural validation of shielded Zcash recipient addresses.
//!
//! This preview validates Sapling addresses (Bech32, ZIP-173) and Unified
//! Addresses (Bech32m, ZIP-316) structurally: lowercase charset, known
//! human-readable part, valid checksum, and expected payload length. That is
//! enough to stop typos, truncation, look-alike characters and casual
//! substitution. Receiver-level decoding of Unified Addresses (F4Jumble and
//! typecodes) moves to the `zcash_address` crate in Milestone 2.
//!
//! Allowlist matching is always an exact comparison of the full encoded
//! string. There is no prefix or suffix matching anywhere in ZecGuard.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Longest address string ZecGuard will look at. Real Unified Addresses with
/// three receivers are well under this.
pub const MAX_ADDRESS_LEN: usize = 1024;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const SAPLING_PAYLOAD_LEN: usize = 43;
const UNIFIED_MIN_PAYLOAD_LEN: usize = 48;

/// Zcash network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Zcash mainnet.
    Main,
    /// Zcash testnet.
    Test,
}

/// The kind of shielded address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressKind {
    /// A Sapling payment address (`zs1…` / `ztestsapling1…`).
    Sapling,
    /// A Unified Address (`u1…` / `utest1…`).
    Unified,
}

/// A shielded recipient that passed structural validation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ShieldedAddress {
    encoded: String,
    kind: AddressKind,
    network: Network,
}

/// Reasons an address string is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddressError {
    /// Empty input.
    #[error("address is empty")]
    Empty,
    /// Longer than [`MAX_ADDRESS_LEN`].
    #[error("address is too long")]
    TooLong,
    /// Contains a byte outside printable ASCII (look-alike or control characters).
    #[error("address contains non-ASCII or non-printable characters")]
    NonAscii,
    /// Contains uppercase characters. ZecGuard only accepts the canonical lowercase form.
    #[error("address must be lowercase")]
    NotLowercase,
    /// A transparent or TEX address. ZecGuard only pays shielded recipients.
    #[error("transparent recipients are not permitted")]
    Transparent,
    /// The prefix is not a known shielded human-readable part.
    #[error("unknown address prefix")]
    UnknownPrefix,
    /// A character outside the Bech32 alphabet.
    #[error("invalid Bech32 character")]
    InvalidChar,
    /// Checksum failure: typo, truncation or tampering.
    #[error("address checksum is invalid")]
    BadChecksum,
    /// The payload does not have the expected size.
    #[error("address payload has the wrong length")]
    BadLength,
    /// Leftover bits after 5-to-8 bit conversion.
    #[error("address has invalid padding")]
    BadPadding,
}

impl ShieldedAddress {
    /// Validates `input` as a shielded Zcash address.
    pub fn parse(input: &str) -> Result<Self, AddressError> {
        if input.is_empty() {
            return Err(AddressError::Empty);
        }
        if input.len() > MAX_ADDRESS_LEN {
            return Err(AddressError::TooLong);
        }
        if !input.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(AddressError::NonAscii);
        }
        // Transparent addresses are Base58 (mixed case), so test for them first.
        if input.starts_with("t1")
            || input.starts_with("t3")
            || input.starts_with("tm")
            || input.starts_with("t2")
            || input.starts_with("tex1")
            || input.starts_with("textest1")
        {
            return Err(AddressError::Transparent);
        }
        if input.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(AddressError::NotLowercase);
        }

        let sep = input.rfind('1').ok_or(AddressError::UnknownPrefix)?;
        let (hrp, rest) = input.split_at(sep);
        let data_part = rest.get(1..).ok_or(AddressError::BadLength)?;

        let (kind, network, constant) = match hrp {
            "zs" => (AddressKind::Sapling, Network::Main, BECH32_CONST),
            "ztestsapling" => (AddressKind::Sapling, Network::Test, BECH32_CONST),
            "u" => (AddressKind::Unified, Network::Main, BECH32M_CONST),
            "utest" => (AddressKind::Unified, Network::Test, BECH32M_CONST),
            _ => return Err(AddressError::UnknownPrefix),
        };

        // Sapling addresses are plain Bech32 and must respect its 90-char limit.
        if kind == AddressKind::Sapling && input.len() > 90 {
            return Err(AddressError::TooLong);
        }
        if data_part.len() < 6 {
            return Err(AddressError::BadLength);
        }

        let values = data_part
            .bytes()
            .map(|c| {
                CHARSET
                    .iter()
                    .position(|&x| x == c)
                    .and_then(|p| u8::try_from(p).ok())
                    .ok_or(AddressError::InvalidChar)
            })
            .collect::<Result<Vec<u8>, _>>()?;

        if polymod_with_hrp(hrp, &values) != constant {
            return Err(AddressError::BadChecksum);
        }

        let payload_5bit = values
            .get(..values.len().saturating_sub(6))
            .ok_or(AddressError::BadLength)?;
        let payload = convert_5_to_8(payload_5bit)?;

        let length_ok = match kind {
            AddressKind::Sapling => payload.len() == SAPLING_PAYLOAD_LEN,
            AddressKind::Unified => payload.len() >= UNIFIED_MIN_PAYLOAD_LEN,
        };
        if !length_ok {
            return Err(AddressError::BadLength);
        }

        Ok(ShieldedAddress {
            encoded: input.to_owned(),
            kind,
            network,
        })
    }

    /// The canonical encoded string.
    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    /// The address kind.
    pub fn kind(&self) -> AddressKind {
        self.kind
    }

    /// The network the address belongs to.
    pub fn network(&self) -> Network {
        self.network
    }
}

impl fmt::Display for ShieldedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encoded)
    }
}

/// Returns `true` if `text` contains something shaped like a shielded or
/// transparent Zcash address. Used to flag memos and messages that try to
/// smuggle in a replacement recipient.
pub fn contains_address_like(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| {
            let t = token.to_ascii_lowercase();
            let long_enough = t.len() >= 30;
            long_enough
                && (t.starts_with("zs1")
                    || t.starts_with("ztestsapling1")
                    || t.starts_with("u1")
                    || t.starts_with("utest1")
                    || t.starts_with("t1")
                    || t.starts_with("t3")
                    || t.starts_with("tm")
                    || t.starts_with("tex1"))
        })
}

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn polymod_with_hrp(hrp: &str, data: &[u8]) -> u32 {
    let high = hrp.bytes().map(|b| b >> 5);
    let low = hrp.bytes().map(|b| b & 0x1f);
    polymod(
        high.chain(std::iter::once(0))
            .chain(low)
            .chain(data.iter().copied()),
    )
}

fn convert_5_to_8(data: &[u8]) -> Result<Vec<u8>, AddressError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(data.len().saturating_mul(5) / 8);
    for &v in data {
        acc = ((acc << 5) | u32::from(v)) & 0x0fff;
        bits = bits.checked_add(5).ok_or(AddressError::BadPadding)?;
        if bits >= 8 {
            bits = bits.checked_sub(8).ok_or(AddressError::BadPadding)?;
            out.push(u8::try_from((acc >> bits) & 0xff).map_err(|_| AddressError::BadPadding)?);
        }
    }
    if bits >= 5 || (acc << (8u32.saturating_sub(bits))) & 0xff != 0 {
        return Err(AddressError::BadPadding);
    }
    Ok(out)
}

/// Encoding helpers, exposed only so tests and fixtures can build valid
/// addresses from known bytes. Not part of the stable API.
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// Encodes `payload` under `hrp` with Bech32 (`bech32m = false`) or Bech32m.
    pub fn encode(hrp: &str, payload: &[u8], bech32m: bool) -> String {
        let mut values: Vec<u8> = Vec::new();
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &b in payload {
            acc = ((acc << 8) | u32::from(b)) & 0xffff;
            bits = bits.saturating_add(8);
            while bits >= 5 {
                bits = bits.saturating_sub(5);
                values.push(u8::try_from((acc >> bits) & 0x1f).unwrap_or(0));
            }
        }
        if bits > 0 {
            values.push(u8::try_from((acc << 5u32.saturating_sub(bits)) & 0x1f).unwrap_or(0));
        }
        let constant = if bech32m { BECH32M_CONST } else { BECH32_CONST };
        let mut with_zeros = values.clone();
        with_zeros.extend_from_slice(&[0; 6]);
        let pm = polymod_with_hrp(hrp, &with_zeros) ^ constant;
        for i in 0..6u32 {
            let shift = 5u32.saturating_mul(5u32.saturating_sub(i));
            values.push(u8::try_from((pm >> shift) & 0x1f).unwrap_or(0));
        }
        let mut out = String::from(hrp);
        out.push('1');
        for v in values {
            out.push(char::from(CHARSET[usize::from(v)]));
        }
        out
    }

    /// A valid testnet Sapling address whose payload is `[seed; 43]`.
    pub fn sapling_test(seed: u8) -> String {
        encode("ztestsapling", &[seed; 43], false)
    }

    /// A valid testnet Unified Address whose payload is `[seed; 64]`.
    pub fn unified_test(seed: u8) -> String {
        encode("utest", &[seed; 64], true)
    }

    /// A valid mainnet Sapling address whose payload is `[seed; 43]`.
    pub fn sapling_main(seed: u8) -> String {
        encode("zs", &[seed; 43], false)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    /// Example address taken verbatim from ZIP-321.
    const ZIP321_SAPLING: &str =
        "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez";

    #[test]
    fn accepts_zip321_example_address() {
        let a = ShieldedAddress::parse(ZIP321_SAPLING).unwrap();
        assert_eq!(a.kind(), AddressKind::Sapling);
        assert_eq!(a.network(), Network::Test);
    }

    #[test]
    fn accepts_generated_addresses() {
        let s = ShieldedAddress::parse(&sapling_test(7)).unwrap();
        assert_eq!(
            (s.kind(), s.network()),
            (AddressKind::Sapling, Network::Test)
        );
        let u = ShieldedAddress::parse(&unified_test(7)).unwrap();
        assert_eq!(
            (u.kind(), u.network()),
            (AddressKind::Unified, Network::Test)
        );
        let m = ShieldedAddress::parse(&sapling_main(7)).unwrap();
        assert_eq!(m.network(), Network::Main);
    }

    #[test]
    fn single_character_substitution_breaks_checksum() {
        let good = sapling_test(9);
        let mut bytes = good.into_bytes();
        let idx = bytes.len() - 10;
        bytes[idx] = if bytes[idx] == b'q' { b'p' } else { b'q' };
        let bad = String::from_utf8(bytes).unwrap();
        assert_eq!(ShieldedAddress::parse(&bad), Err(AddressError::BadChecksum));
    }

    #[test]
    fn truncation_is_rejected() {
        let good = unified_test(3);
        let bad = &good[..good.len() - 1];
        assert!(ShieldedAddress::parse(bad).is_err());
    }

    #[test]
    fn rejects_transparent_and_tex() {
        for t in [
            "t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU",
            "tmEZhbWHTpdKMw5it8YDspUXSMGQyhwovpU",
            "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte",
        ] {
            assert_eq!(ShieldedAddress::parse(t), Err(AddressError::Transparent));
        }
    }

    #[test]
    fn rejects_lookalikes_case_and_whitespace() {
        let good = sapling_test(1);
        assert_eq!(
            ShieldedAddress::parse(&good.to_uppercase()),
            Err(AddressError::NotLowercase)
        );
        // Cyrillic 'а' in place of Latin 'a'.
        let homoglyph = good.replacen('q', "а", 1);
        assert_eq!(
            ShieldedAddress::parse(&homoglyph),
            Err(AddressError::NonAscii)
        );
        assert_eq!(
            ShieldedAddress::parse(&format!("{good} ")),
            Err(AddressError::NonAscii)
        );
        assert_eq!(
            ShieldedAddress::parse(&format!("{good}\u{200b}")),
            Err(AddressError::NonAscii)
        );
    }

    #[test]
    fn rejects_wrong_checksum_variant() {
        // A Sapling HRP with a Bech32m checksum must fail.
        let wrong = encode("ztestsapling", &[5; 43], true);
        assert_eq!(
            ShieldedAddress::parse(&wrong),
            Err(AddressError::BadChecksum)
        );
        // A Unified HRP with a plain Bech32 checksum must fail.
        let wrong = encode("utest", &[5; 64], false);
        assert_eq!(
            ShieldedAddress::parse(&wrong),
            Err(AddressError::BadChecksum)
        );
    }

    #[test]
    fn rejects_wrong_payload_length_and_unknown_hrp() {
        let short = encode("ztestsapling", &[5; 42], false);
        assert_eq!(ShieldedAddress::parse(&short), Err(AddressError::BadLength));
        let short_ua = encode("utest", &[5; 40], true);
        assert_eq!(
            ShieldedAddress::parse(&short_ua),
            Err(AddressError::BadLength)
        );
        let other = encode("bc", &[5; 20], false);
        assert_eq!(
            ShieldedAddress::parse(&other),
            Err(AddressError::UnknownPrefix)
        );
        assert_eq!(ShieldedAddress::parse(""), Err(AddressError::Empty));
    }

    #[test]
    fn detects_address_like_tokens_in_text() {
        assert!(contains_address_like(&format!(
            "please pay {} instead",
            sapling_test(4)
        )));
        assert!(contains_address_like(
            "send to t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU now"
        ));
        assert!(!contains_address_like(
            "Invoice 2041 for 3 API calls, thanks"
        ));
    }
}
