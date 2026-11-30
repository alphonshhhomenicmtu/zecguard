//! A strict ZIP-321 payment-request parser for untrusted input.
//!
//! ZIP-321 URIs reach ZecGuard from merchants, invoices and model output, so
//! this parser is narrower than the spec allows. Anything ambiguous is an
//! error:
//!
//! - the scheme must be exactly `zcash:` (lowercase);
//! - only single-payment requests are accepted in this preview; any indexed
//!   parameter (`amount.1`, `address.2`, ...) is refused;
//! - parameter names must be lowercase ASCII letters, digits, `-` and `.`;
//!   `Amount`, `ADDRESS` or `REQ-x` are refused rather than ignored, so a
//!   downstream wallet that folds case cannot read a different request;
//! - duplicate parameters are refused;
//! - unknown `req-` parameters are refused (as ZIP-321 requires);
//! - raw characters outside the ZIP-321 `qchar` set, and any percent-encoding
//!   that decodes to invalid UTF-8, are refused. This includes the values of
//!   unknown optional parameters, which are decoded and checked even though
//!   their content is then ignored;
//! - a raw `?` or `=` inside a parameter value is refused (`qchar` excludes
//!   both, and they are a classic source of parser differentials);
//! - `memo` must be canonical unpadded base64url and decode to at most 512
//!   bytes of UTF-8 text;
//! - amounts use the same strict decimal grammar as [`Zatoshis::parse_zec`].
//!
//! The parser does not decide whether a request is acceptable. It only turns
//! text into a typed [`PaymentRequest`], which the engine then screens.

use crate::amount::{AmountError, Zatoshis};
use crate::text::MAX_MEMO_BYTES;

/// Longest URI ZecGuard will parse.
pub const MAX_URI_LEN: usize = 2048;

/// A parsed single-recipient ZIP-321 request. Fields are still untrusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentRequest {
    /// Recipient address exactly as written in the URI.
    pub address: String,
    /// Requested amount, if present.
    pub amount: Option<Zatoshis>,
    /// Decoded memo text, if present.
    pub memo: Option<String>,
    /// Percent-decoded `message`, if present.
    pub message: Option<String>,
    /// Percent-decoded `label`, if present.
    pub label: Option<String>,
}

/// Reasons a URI is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Zip321Error {
    /// Longer than [`MAX_URI_LEN`].
    #[error("URI is too long")]
    TooLong,
    /// Scheme is not exactly `zcash:`.
    #[error("URI scheme must be `zcash:`")]
    BadScheme,
    /// A raw character outside the allowed set.
    #[error("URI contains a forbidden character (0x{0:02x})")]
    ForbiddenChar(u8),
    /// Bad `%XX` sequence or invalid UTF-8 after decoding.
    #[error("invalid percent-encoding")]
    BadPercentEncoding,
    /// No recipient address.
    #[error("URI has no recipient address")]
    MissingAddress,
    /// A parameter without `=`, with an empty name, or an empty value.
    #[error("malformed parameter `{0}`")]
    MalformedParam(String),
    /// A parameter appears more than once.
    #[error("duplicate parameter `{0}`")]
    DuplicateParam(String),
    /// Indexed parameters (multi-payment requests) are not accepted.
    #[error("multi-payment requests are not supported (`{0}`)")]
    MultiPayment(String),
    /// A `req-` parameter we do not understand. ZIP-321 requires refusal.
    #[error("unsupported required parameter `{0}`")]
    UnknownRequired(String),
    /// The amount failed strict parsing.
    #[error("invalid amount: {0}")]
    BadAmount(AmountError),
    /// The memo was not canonical base64url.
    #[error("memo is not canonical unpadded base64url")]
    BadMemoEncoding,
    /// The decoded memo is over 512 bytes.
    #[error("memo exceeds 512 bytes")]
    MemoTooLong,
    /// The decoded memo is binary rather than UTF-8 text.
    #[error("memo is not UTF-8 text")]
    MemoNotText,
}

/// Parses a ZIP-321 URI under the strict rules described in the module docs.
pub fn parse(uri: &str) -> Result<PaymentRequest, Zip321Error> {
    if uri.len() > MAX_URI_LEN {
        return Err(Zip321Error::TooLong);
    }
    if let Some(&b) = uri.as_bytes().iter().find(|&&b| !is_uri_char(b)) {
        return Err(Zip321Error::ForbiddenChar(b));
    }
    let rest = uri.strip_prefix("zcash:").ok_or(Zip321Error::BadScheme)?;

    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };

    let mut address = (!path.is_empty()).then(|| path.to_owned());
    let mut amount = None;
    let mut memo = None;
    let mut message = None;
    let mut label = None;
    let mut seen: Vec<String> = Vec::new();

    for param in query.into_iter().flat_map(|q| q.split('&')) {
        let (name, raw_value) = param
            .split_once('=')
            .ok_or_else(|| Zip321Error::MalformedParam(param.to_owned()))?;
        if name.is_empty() || raw_value.is_empty() {
            return Err(Zip321Error::MalformedParam(param.to_owned()));
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(Zip321Error::MalformedParam(param.to_owned()));
        }
        if raw_value.bytes().any(|b| b == b'?' || b == b'=') {
            return Err(Zip321Error::MalformedParam(param.to_owned()));
        }
        if name.contains('.') {
            return Err(Zip321Error::MultiPayment(name.to_owned()));
        }
        if seen.iter().any(|s| s == name) {
            return Err(Zip321Error::DuplicateParam(name.to_owned()));
        }
        seen.push(name.to_owned());

        match name {
            "address" => {
                if address.is_some() {
                    return Err(Zip321Error::DuplicateParam("address".into()));
                }
                address = Some(percent_decode(raw_value)?);
            }
            "amount" => {
                amount = Some(Zatoshis::parse_zec(raw_value).map_err(Zip321Error::BadAmount)?);
            }
            "memo" => {
                let bytes = base64url_decode(raw_value)?;
                if bytes.len() > MAX_MEMO_BYTES {
                    return Err(Zip321Error::MemoTooLong);
                }
                let text = String::from_utf8(bytes).map_err(|_| Zip321Error::MemoNotText)?;
                memo = Some(text);
            }
            "message" => message = Some(percent_decode(raw_value)?),
            "label" => label = Some(percent_decode(raw_value)?),
            other if other.starts_with("req-") => {
                return Err(Zip321Error::UnknownRequired(other.to_owned()));
            }
            // ZIP-321 says unknown optional parameters must be ignored. Their
            // values are still decoded, so bad percent-encoding is refused
            // everywhere and not only in the parameters we read.
            _ => {
                percent_decode(raw_value)?;
            }
        }
    }

    Ok(PaymentRequest {
        address: address.ok_or(Zip321Error::MissingAddress)?,
        amount,
        memo,
        message,
        label,
    })
}

/// ZIP-321 `qchar` plus the structural characters `:`, `?`, `&`, `=`, `%`.
fn is_uri_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b':'
                | b'@'
                | b'?'
                | b'&'
                | b'='
                | b'%'
        )
}

fn percent_decode(s: &str) -> Result<String, Zip321Error> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hi = bytes.get(i.saturating_add(1)).copied().and_then(hex_val);
            let lo = bytes.get(i.saturating_add(2)).copied().and_then(hex_val);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push((h << 4) | l),
                _ => return Err(Zip321Error::BadPercentEncoding),
            }
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    String::from_utf8(out).map_err(|_| Zip321Error::BadPercentEncoding)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => b.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn base64url_val(b: u8) -> Option<u32> {
    let v = match b {
        b'A'..=b'Z' => b.checked_sub(b'A')?,
        b'a'..=b'z' => b.checked_sub(b'a')?.checked_add(26)?,
        b'0'..=b'9' => b.checked_sub(b'0')?.checked_add(52)?,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// Decodes canonical unpadded base64url. Rejects padding, stray characters,
/// impossible lengths and non-zero trailing bits.
fn base64url_decode(s: &str) -> Result<Vec<u8>, Zip321Error> {
    if s.len() % 4 == 1 {
        return Err(Zip321Error::BadMemoEncoding);
    }
    let mut out = Vec::with_capacity(s.len().saturating_mul(3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let v = base64url_val(b).ok_or(Zip321Error::BadMemoEncoding)?;
        acc = ((acc << 6) | v) & 0x3fff;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((acc >> bits) & 0xff).map_err(|_| Zip321Error::BadMemoEncoding)?);
        }
    }
    let mask = (1u32 << bits).saturating_sub(1);
    if acc & mask != 0 {
        return Err(Zip321Error::BadMemoEncoding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str =
        "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez";

    #[test]
    fn parses_zip321_example() {
        let uri = format!(
            "zcash:{ADDR}?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg&message=Thank%20you%20for%20your%20purchase"
        );
        let r = parse(&uri).unwrap();
        assert_eq!(r.address, ADDR);
        assert_eq!(r.amount.unwrap().into_u64(), 100_000_000);
        assert_eq!(r.memo.as_deref(), Some("This is a simple memo."));
        assert_eq!(r.message.as_deref(), Some("Thank you for your purchase"));
    }

    #[test]
    fn address_may_be_a_parameter() {
        let r = parse(&format!("zcash:?address={ADDR}&amount=0.5")).unwrap();
        assert_eq!(r.address, ADDR);
    }

    #[test]
    fn rejects_bad_scheme() {
        assert_eq!(
            parse(&format!("bitcoin:{ADDR}")),
            Err(Zip321Error::BadScheme)
        );
        assert_eq!(parse(&format!("ZCASH:{ADDR}")), Err(Zip321Error::BadScheme));
    }

    #[test]
    fn rejects_raw_forbidden_characters() {
        assert_eq!(
            parse(&format!("zcash:{ADDR}?message=hi there")),
            Err(Zip321Error::ForbiddenChar(b' '))
        );
        assert_eq!(
            parse(&format!("zcash:{ADDR}?amount=1\n")),
            Err(Zip321Error::ForbiddenChar(b'\n'))
        );
        assert!(matches!(
            parse(&format!("zcash:{ADDR}?message=caf\u{e9}")),
            Err(Zip321Error::ForbiddenChar(_))
        ));
    }

    #[test]
    fn rejects_duplicates_and_multi_payment() {
        assert_eq!(
            parse(&format!("zcash:{ADDR}?amount=1&amount=2")),
            Err(Zip321Error::DuplicateParam("amount".into()))
        );
        assert_eq!(
            parse(&format!("zcash:{ADDR}?address={ADDR}")),
            Err(Zip321Error::DuplicateParam("address".into()))
        );
        assert_eq!(
            parse(&format!(
                "zcash:{ADDR}?amount=1&address.1={ADDR}&amount.1=5"
            )),
            Err(Zip321Error::MultiPayment("address.1".into()))
        );
    }

    #[test]
    fn rejects_unknown_required_but_ignores_optional() {
        assert_eq!(
            parse(&format!("zcash:{ADDR}?amount=1&req-futurefeature=1")),
            Err(Zip321Error::UnknownRequired("req-futurefeature".into()))
        );
        assert!(parse(&format!("zcash:{ADDR}?amount=1&futurefeature=1")).is_ok());
    }

    #[test]
    fn rejects_malformed_params() {
        for q in [
            "amount",
            "amount=",
            "=1",
            "am%20ount=1",
            "amount=1&&label=x",
            "Amount=1",
        ] {
            assert!(parse(&format!("zcash:{ADDR}?{q}")).is_err(), "accepted {q}");
        }
    }

    #[test]
    fn rejects_bad_amounts() {
        assert!(matches!(
            parse(&format!("zcash:{ADDR}?amount=1.123456789")),
            Err(Zip321Error::BadAmount(_))
        ));
        assert!(matches!(
            parse(&format!("zcash:{ADDR}?amount=21000001")),
            Err(Zip321Error::BadAmount(AmountError::ExceedsMaxMoney))
        ));
    }

    #[test]
    fn rejects_bad_memo_encodings() {
        // Padding is refused before decoding: a raw `=` may not appear in a value.
        assert!(matches!(
            parse(&format!("zcash:{ADDR}?memo=aGk=")),
            Err(Zip321Error::MalformedParam(_))
        ));
        // Standard-alphabet characters, impossible length, dirty trailing bits.
        for m in ["a+bc", "a", "aGl"] {
            assert_eq!(
                parse(&format!("zcash:{ADDR}?memo={m}")),
                Err(Zip321Error::BadMemoEncoding),
                "accepted {m}"
            );
        }
        // 0xff 0xfe is not UTF-8.
        assert_eq!(
            parse(&format!("zcash:{ADDR}?memo=__4")),
            Err(Zip321Error::MemoNotText)
        );
    }

    #[test]
    fn rejects_bad_percent_encoding() {
        assert_eq!(
            parse(&format!("zcash:{ADDR}?message=%zz")),
            Err(Zip321Error::BadPercentEncoding)
        );
        assert_eq!(
            parse(&format!("zcash:{ADDR}?message=%ff")),
            Err(Zip321Error::BadPercentEncoding)
        );
    }

    #[test]
    fn rejects_non_lowercase_parameter_names() {
        for q in [
            "amount=0.01&Amount=50",
            "amount=0.01&AMOUNT=50",
            &format!("amount=0.01&Address={ADDR}"),
            "amount=0.01&REQ-foo=1",
            "amount=0.01&Req-foo=1",
            "amount=0.01&Memo=aGk",
            "amount=0.01&Futurefeature=1",
        ] {
            assert!(
                matches!(
                    parse(&format!("zcash:{ADDR}?{q}")),
                    Err(Zip321Error::MalformedParam(_))
                ),
                "accepted {q}"
            );
        }
    }

    #[test]
    fn rejects_bad_percent_encoding_in_unknown_optional_params() {
        for q in ["foo=%zz", "foo=%ff", "foo=%4", "foo=%"] {
            assert_eq!(
                parse(&format!("zcash:{ADDR}?amount=1&{q}")),
                Err(Zip321Error::BadPercentEncoding),
                "accepted {q}"
            );
        }
        // Well-formed unknown optional parameters are still ignored.
        assert!(parse(&format!("zcash:{ADDR}?amount=1&foo=caf%C3%A9")).is_ok());
    }

    #[test]
    fn rejects_raw_question_mark_or_equals_in_values() {
        for q in [
            "amount=1&message=a=b",
            "amount=1&message=a?b",
            "amount=1?amount=50",
            "amount=1&label==x",
            "amount=1&foo=x?y",
            "amount=1&foo=x=y",
        ] {
            assert!(
                matches!(
                    parse(&format!("zcash:{ADDR}?{q}")),
                    Err(Zip321Error::MalformedParam(_))
                ),
                "accepted {q}"
            );
        }
        // Percent-encoded forms are fine and decode as expected.
        let r = parse(&format!("zcash:{ADDR}?amount=1&message=a%3Db%3Fc")).unwrap();
        assert_eq!(r.message.as_deref(), Some("a=b?c"));
    }

    #[test]
    fn missing_address_is_an_error() {
        assert_eq!(parse("zcash:?amount=1"), Err(Zip321Error::MissingAddress));
    }
}
