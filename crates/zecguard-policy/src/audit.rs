//! Append-only, SHA-256 hash-chained audit log (JSON Lines).
//!
//! Each line is one [`AuditEntry`]. Its `hash` is
//! `SHA-256("zecguard:audit:v1" || canonical_json(entry without hash))`, and
//! the canonical body includes `prev`, the previous entry's hash. The first
//! entry uses 64 zero hex digits as `prev`. Editing, reordering, inserting or
//! deleting any line breaks the chain from that point on.
//!
//! Truncating the tail cannot be detected from the file alone. Anchor the
//! head hash somewhere the agent cannot write (a forum post, a second
//! machine, a git commit) and pass it to [`verify`] as `expected_head`.
//!
//! Memos are never written in plaintext; only their SHA-256 is logged.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::{Evaluation, Proposal};
use crate::hex;

/// `prev` value of the first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const DOMAIN: &[u8] = b"zecguard:audit:v1";

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    /// The engine evaluated a proposal.
    Evaluated,
    /// A human confirmed a held payment.
    Confirmed,
    /// A human denied a held payment.
    Denied,
    /// The wallet reported a broadcast transaction.
    Broadcast,
}

/// The hashed part of an entry. Field order is the canonical order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditBody {
    /// Position in the chain, starting at 0.
    pub seq: u64,
    /// Unix time in seconds.
    pub ts: u64,
    /// Event kind.
    pub event: AuditEvent,
    /// Verdict, for `evaluated` events.
    pub verdict: Option<String>,
    /// Reason codes.
    pub reasons: Vec<String>,
    /// Proposal fingerprint (also the hold id).
    pub idempotency_key: Option<String>,
    /// Recipient as proposed.
    pub recipient: Option<String>,
    /// Amount in zatoshis.
    pub amount_zat: Option<u64>,
    /// Fee in zatoshis.
    pub fee_zat: Option<u64>,
    /// SHA-256 of the memo bytes.
    pub memo_sha256: Option<String>,
    /// Transaction id, for `broadcast` events.
    pub txid: Option<String>,
    /// Hash of the previous entry.
    pub prev: String,
}

/// One line of the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// The hashed body.
    #[serde(flatten)]
    pub body: AuditBody,
    /// `SHA-256(domain || canonical_json(body))`, lowercase hex.
    pub hash: String,
}

fn hash_body(body: &AuditBody) -> Result<String, serde_json::Error> {
    let canonical = serde_json::to_vec(body)?;
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(&canonical);
    Ok(hex::encode(&h.finalize()))
}

/// Data for a new entry, before chaining.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// Event kind (defaults to `Evaluated`).
    pub event: Option<AuditEvent>,
    /// Verdict text.
    pub verdict: Option<String>,
    /// Reason codes.
    pub reasons: Vec<String>,
    /// Fingerprint.
    pub idempotency_key: Option<String>,
    /// Recipient.
    pub recipient: Option<String>,
    /// Amount.
    pub amount_zat: Option<u64>,
    /// Fee.
    pub fee_zat: Option<u64>,
    /// Memo (hashed before writing).
    pub memo: Option<String>,
    /// Transaction id.
    pub txid: Option<String>,
}

impl Record {
    /// Builds a record for an evaluated proposal.
    pub fn evaluated(p: &Proposal, e: &Evaluation) -> Self {
        Record {
            event: Some(AuditEvent::Evaluated),
            verdict: Some(e.verdict.to_string()),
            reasons: e.reasons.iter().map(reason_code).collect(),
            idempotency_key: e.idempotency_key.clone(),
            recipient: Some(p.recipient.clone()),
            amount_zat: Some(p.amount_zat.into_u64()),
            fee_zat: Some(p.fee_zat.into_u64()),
            memo: p.memo.clone(),
            txid: None,
        }
    }
}

/// The `code` tag of a reason, for compact logging.
pub fn reason_code(r: &crate::engine::Reason) -> String {
    serde_json::to_value(r)
        .ok()
        .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

/// An in-memory chain head that appends entries to a writer.
#[derive(Debug)]
pub struct AuditChain<W: Write> {
    out: W,
    next_seq: u64,
    head: String,
    last_ts: u64,
}

/// Errors while writing.
#[derive(Debug, thiserror::Error)]
pub enum AppendError {
    /// Writer failed.
    #[error("audit write failed: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization failed.
    #[error("audit serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    /// Timestamp older than the last entry.
    #[error("audit timestamp went backwards")]
    ClockWentBackwards,
    /// Sequence number space exhausted.
    #[error("audit sequence overflow")]
    SeqOverflow,
}

impl<W: Write> AuditChain<W> {
    /// Starts a new chain at genesis.
    pub fn new(out: W) -> Self {
        AuditChain {
            out,
            next_seq: 0,
            head: GENESIS.to_owned(),
            last_ts: 0,
        }
    }

    /// Continues an existing chain from a verified summary.
    pub fn resume(out: W, summary: &Summary) -> Self {
        AuditChain {
            out,
            next_seq: summary.entries,
            head: summary.head.clone(),
            last_ts: summary.last_ts,
        }
    }

    /// Current head hash.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// Appends one entry and flushes it.
    pub fn append(&mut self, ts: u64, r: Record) -> Result<AuditEntry, AppendError> {
        if ts < self.last_ts {
            return Err(AppendError::ClockWentBackwards);
        }
        let body = AuditBody {
            seq: self.next_seq,
            ts,
            event: r.event.unwrap_or(AuditEvent::Evaluated),
            verdict: r.verdict,
            reasons: r.reasons,
            idempotency_key: r.idempotency_key,
            recipient: r.recipient,
            amount_zat: r.amount_zat,
            fee_zat: r.fee_zat,
            memo_sha256: r.memo.map(|m| hex::encode(&Sha256::digest(m.as_bytes()))),
            txid: r.txid,
            prev: self.head.clone(),
        };
        let hash = hash_body(&body)?;
        let entry = AuditEntry { body, hash };
        serde_json::to_writer(&mut self.out, &entry)?;
        self.out.write_all(b"\n")?;
        self.out.flush()?;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(AppendError::SeqOverflow)?;
        self.head = entry.hash.clone();
        self.last_ts = ts;
        Ok(entry)
    }
}

/// Result of a successful verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Number of entries.
    pub entries: u64,
    /// Hash of the last entry (or [`GENESIS`] for an empty log).
    pub head: String,
    /// Timestamp of the last entry.
    pub last_ts: u64,
}

/// Why verification failed. `line` is 1-based.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The reader failed.
    #[error("read error: {0}")]
    Io(String),
    /// The line is not a valid entry.
    #[error("line {line}: not a valid audit entry: {detail}")]
    Malformed {
        /// Line number.
        line: u64,
        /// Parser message.
        detail: String,
    },
    /// `seq` is not the expected value.
    #[error("line {line}: expected seq {expected}, found {found}")]
    SeqMismatch {
        /// Line number.
        line: u64,
        /// Expected seq.
        expected: u64,
        /// Found seq.
        found: u64,
    },
    /// `prev` does not match the previous hash.
    #[error("line {line}: chain broken (prev does not match previous hash)")]
    PrevMismatch {
        /// Line number.
        line: u64,
    },
    /// `hash` does not match the body.
    #[error("line {line}: entry hash does not match its contents")]
    HashMismatch {
        /// Line number.
        line: u64,
    },
    /// `ts` is older than the previous entry.
    #[error("line {line}: timestamp went backwards")]
    TimestampRegression {
        /// Line number.
        line: u64,
    },
    /// The final hash is not the anchored head.
    #[error("head hash {found} does not match expected {expected} (log truncated or replaced)")]
    HeadMismatch {
        /// Anchored head.
        expected: String,
        /// Actual head.
        found: String,
    },
}

/// Verifies a JSONL audit log end to end.
pub fn verify<R: BufRead>(reader: R, expected_head: Option<&str>) -> Result<Summary, VerifyError> {
    let mut summary = Summary {
        entries: 0,
        head: GENESIS.to_owned(),
        last_ts: 0,
    };
    let mut line_no: u64 = 0;
    for line in reader.lines() {
        line_no = line_no.saturating_add(1);
        let line = line.map_err(|e| VerifyError::Io(e.to_string()))?;
        let entry: AuditEntry =
            serde_json::from_str(&line).map_err(|e| VerifyError::Malformed {
                line: line_no,
                detail: e.to_string(),
            })?;
        if entry.body.seq != summary.entries {
            return Err(VerifyError::SeqMismatch {
                line: line_no,
                expected: summary.entries,
                found: entry.body.seq,
            });
        }
        if entry.body.prev != summary.head {
            return Err(VerifyError::PrevMismatch { line: line_no });
        }
        if entry.body.ts < summary.last_ts {
            return Err(VerifyError::TimestampRegression { line: line_no });
        }
        let recomputed = hash_body(&entry.body).map_err(|e| VerifyError::Malformed {
            line: line_no,
            detail: e.to_string(),
        })?;
        if recomputed != entry.hash {
            return Err(VerifyError::HashMismatch { line: line_no });
        }
        summary.entries = summary.entries.saturating_add(1);
        summary.head = entry.hash;
        summary.last_ts = entry.body.ts;
    }
    if let Some(expected) = expected_head {
        if expected != summary.head {
            return Err(VerifyError::HeadMismatch {
                expected: expected.to_owned(),
                found: summary.head,
            });
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_log(n: u64) -> (Vec<u8>, String) {
        let mut chain = AuditChain::new(Vec::new());
        for i in 0..n {
            chain
                .append(
                    1_000 + i,
                    Record {
                        verdict: Some("reject".into()),
                        reasons: vec!["not_allowlisted".into()],
                        amount_zat: Some(i),
                        memo: Some(format!("memo {i}")),
                        ..Record::default()
                    },
                )
                .unwrap();
        }
        let head = chain.head().to_owned();
        (chain.out, head)
    }

    fn lines(buf: &[u8]) -> Vec<String> {
        String::from_utf8(buf.to_vec())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn join(lines: &[String]) -> Vec<u8> {
        let mut s = lines.join("\n");
        s.push('\n');
        s.into_bytes()
    }

    #[test]
    fn valid_chain_verifies_with_anchor() {
        let (buf, head) = sample_log(5);
        let s = verify(&buf[..], Some(&head)).unwrap();
        assert_eq!(s.entries, 5);
        assert_eq!(s.head, head);
    }

    #[test]
    fn empty_log_is_genesis() {
        let s = verify(&b""[..], None).unwrap();
        assert_eq!((s.entries, s.head.as_str()), (0, GENESIS));
    }

    #[test]
    fn memo_is_never_logged_in_plaintext() {
        let (buf, _) = sample_log(1);
        let text = String::from_utf8(buf).unwrap();
        assert!(!text.contains("memo 0"));
        assert!(text.contains("memo_sha256"));
    }

    #[test]
    fn edited_field_is_detected() {
        let (buf, _) = sample_log(3);
        let mut l = lines(&buf);
        l[1] = l[1].replace("\"amount_zat\":1", "\"amount_zat\":9");
        assert_eq!(
            verify(&join(&l)[..], None),
            Err(VerifyError::HashMismatch { line: 2 })
        );
    }

    #[test]
    fn deleted_and_reordered_lines_are_detected() {
        let (buf, _) = sample_log(3);
        let l = lines(&buf);
        let deleted = vec![l[0].clone(), l[2].clone()];
        assert!(matches!(
            verify(&join(&deleted)[..], None),
            Err(VerifyError::SeqMismatch { line: 2, .. })
        ));
        let swapped = vec![l[1].clone(), l[0].clone(), l[2].clone()];
        assert!(matches!(
            verify(&join(&swapped)[..], None),
            Err(VerifyError::SeqMismatch { line: 1, .. })
        ));
    }

    #[test]
    fn rehashed_forgery_breaks_the_next_link() {
        // An attacker edits entry 1 and recomputes its hash. Entry 2 still
        // points at the old hash.
        let (buf, _) = sample_log(3);
        let l = lines(&buf);
        let mut e: AuditEntry = serde_json::from_str(&l[1]).unwrap();
        e.body.amount_zat = Some(999);
        e.hash = hash_body(&e.body).unwrap();
        let forged = vec![
            l[0].clone(),
            serde_json::to_string(&e).unwrap(),
            l[2].clone(),
        ];
        assert_eq!(
            verify(&join(&forged)[..], None),
            Err(VerifyError::PrevMismatch { line: 3 })
        );
    }

    #[test]
    fn truncation_is_caught_by_anchor() {
        let (buf, head) = sample_log(3);
        let l = lines(&buf);
        let truncated = join(&l[..2]);
        assert!(verify(&truncated[..], None).is_ok());
        assert!(matches!(
            verify(&truncated[..], Some(&head)),
            Err(VerifyError::HeadMismatch { .. })
        ));
    }

    #[test]
    fn unknown_fields_and_garbage_are_rejected() {
        let (buf, _) = sample_log(1);
        let l = lines(&buf);
        let extra = vec![l[0].replacen('{', "{\"approved_by\":\"agent\",", 1)];
        assert!(matches!(
            verify(&join(&extra)[..], None),
            Err(VerifyError::Malformed { line: 1, .. })
        ));
        assert!(matches!(
            verify(&b"not json\n"[..], None),
            Err(VerifyError::Malformed { line: 1, .. })
        ));
    }

    #[test]
    fn append_refuses_backwards_clock() {
        let mut chain = AuditChain::new(Vec::new());
        chain.append(10, Record::default()).unwrap();
        assert!(matches!(
            chain.append(9, Record::default()),
            Err(AppendError::ClockWentBackwards)
        ));
    }
}
