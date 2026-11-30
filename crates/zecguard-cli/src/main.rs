//! `zecguard`: validate policies, dry-run payment proposals, and verify
//! audit logs. This tool never talks to a wallet and never sees keys.

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::json;
use zecguard_policy::amount::ZIP317_MIN_FEE;
use zecguard_policy::audit::{self, AuditChain, Record};
use zecguard_policy::{Engine, Network, Policy, Proposal, Verdict, Zatoshis};

#[derive(Parser)]
#[command(
    name = "zecguard",
    version,
    about = "Spend-policy firewall for AI agents paying in shielded ZEC (Milestone 1 preview)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Policy file commands.
    Policy {
        #[command(subcommand)]
        action: PolicyCmd,
    },
    /// Dry-run a batch of payment requests against a policy. Nothing is sent.
    Evaluate {
        /// Policy file (.toml or .json).
        #[arg(long)]
        policy: PathBuf,
        /// JSON array of requests.
        #[arg(long)]
        requests: PathBuf,
        /// Unix time to evaluate at (defaults to the system clock).
        #[arg(long)]
        now: Option<u64>,
        /// Write a hash-chained audit log of every decision to this file.
        #[arg(long)]
        audit_out: Option<PathBuf>,
    },
    /// Audit log commands.
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Validate a policy file. Exits non-zero if the guard would refuse to start.
    Validate {
        /// Policy file (.toml or .json).
        file: PathBuf,
        /// Unix time to validate against (defaults to the system clock).
        #[arg(long)]
        now: Option<u64>,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Verify the hash chain of a JSONL audit log.
    Verify {
        /// Audit log file.
        file: PathBuf,
        /// Head hash anchored elsewhere; detects truncation.
        #[arg(long)]
        expect_head: Option<String>,
    },
}

/// One request in an `evaluate` batch.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    proposal: Option<Proposal>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    invoice_id: Option<String>,
    #[serde(default)]
    fee_zat: Option<Zatoshis>,
    /// Seconds after `--now` at which this request arrives.
    #[serde(default)]
    offset_secs: u64,
}

fn system_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Policy {
            action: PolicyCmd::Validate { file, now },
        } => validate(&file, now.unwrap_or_else(system_now)),
        Command::Evaluate {
            policy,
            requests,
            now,
            audit_out,
        } => evaluate(
            &policy,
            &requests,
            now.unwrap_or_else(system_now),
            audit_out.as_deref(),
        ),
        Command::Audit {
            action: AuditCmd::Verify { file, expect_head },
        } => verify(&file, expect_head.as_deref()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn load_policy(path: &Path, now: u64) -> Result<Policy, String> {
    Policy::load(path, now).map_err(|e| format!("policy refused, guard will not start: {e}"))
}

fn validate(path: &Path, now: u64) -> Result<(), String> {
    let p = load_policy(path, now)?;
    let d = p.document();
    println!("policy OK: {}", path.display());
    let network = match d.network {
        Network::Main => "main",
        Network::Test => "test",
    };
    println!("  network            {network}");
    println!("  expires_at         {}", d.expires_at);
    println!("  per payment        {}", d.caps.per_payment_zat);
    println!(
        "  hourly / daily     {} / {}",
        d.caps.hourly_zat, d.caps.daily_zat
    );
    println!(
        "  payments per hour  {} (day {})",
        d.caps.max_payments_per_hour, d.caps.max_payments_per_day
    );
    println!("  proposals per hour {}", d.caps.max_proposals_per_hour);
    println!("  max fee            {}", d.caps.max_fee_zat);
    println!("  confirm above      {}", d.confirm.above_zat);
    println!("  allowlist          {} recipient(s)", d.allow.len());
    Ok(())
}

fn evaluate(
    policy: &Path,
    requests: &Path,
    now: u64,
    audit_out: Option<&Path>,
) -> Result<(), String> {
    let mut engine = Engine::new(load_policy(policy, now)?);
    let raw =
        std::fs::read_to_string(requests).map_err(|e| format!("cannot read requests: {e}"))?;
    let items: Vec<serde_json::Value> =
        serde_json::from_str(&raw).map_err(|e| format!("requests must be a JSON array: {e}"))?;

    let mut chain = match audit_out {
        Some(p) => {
            let f = File::options()
                .create_new(true)
                .write(true)
                .open(p)
                .map_err(|e| {
                    format!(
                        "cannot create audit log {} (it must not exist yet): {e}",
                        p.display()
                    )
                })?;
            Some(AuditChain::new(f))
        }
        None => None,
    };

    let stdout = io::stdout();
    let mut out = stdout.lock();
    let (mut approved, mut held, mut rejected) = (0u32, 0u32, 0u32);
    let mut last_ts = now;

    for (i, item) in items.into_iter().enumerate() {
        let decoded: Result<Request, _> = serde_json::from_value(item);
        let (ts, line, record) = match decoded {
            Err(e) => {
                let line = json!({
                    "index": i,
                    "verdict": Verdict::Reject,
                    "reasons": [{ "code": "malformed_request", "detail": e.to_string() }],
                });
                (last_ts, line, malformed_record())
            }
            Ok(req) => {
                let ts = now.saturating_add(req.offset_secs);
                let (line, record) = match (req.proposal, req.uri) {
                    (Some(p), None) => {
                        let ev = engine.evaluate(&p, ts);
                        let record = Record::evaluated(&p, &ev);
                        (json!({ "index": i, "evaluation": ev }), record)
                    }
                    (None, Some(uri)) => {
                        let fee = req.fee_zat.unwrap_or(ZIP317_MIN_FEE);
                        let invoice = req.invoice_id.unwrap_or_else(|| format!("request-{i}"));
                        let ev = engine.evaluate_uri(&uri, &invoice, fee, ts);
                        let record = match Proposal::from_zip321(&uri, &invoice, fee) {
                            Ok(p) => Record::evaluated(&p, &ev),
                            Err(_) => Record {
                                verdict: Some(ev.verdict.to_string()),
                                reasons: ev.reasons.iter().map(audit::reason_code).collect(),
                                ..Record::default()
                            },
                        };
                        (json!({ "index": i, "evaluation": ev }), record)
                    }
                    _ => {
                        let line = json!({
                            "index": i,
                            "verdict": Verdict::Reject,
                            "reasons": [{
                                "code": "malformed_request",
                                "detail": "give exactly one of `proposal` or `uri`",
                            }],
                        });
                        (line, malformed_record())
                    }
                };
                (ts, line, record)
            }
        };
        // The engine rejects a request whose clock went backwards; the audit
        // log still records it, at the latest time already in the chain.
        let ts = ts.max(last_ts);
        last_ts = ts;

        let verdict = record.verdict.clone().unwrap_or_default();
        match verdict.as_str() {
            "auto_approve" => approved = approved.saturating_add(1),
            "hold_for_human" => held = held.saturating_add(1),
            _ => rejected = rejected.saturating_add(1),
        }
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
        if let Some(c) = chain.as_mut() {
            c.append(ts, record).map_err(|e| e.to_string())?;
        }
    }

    eprintln!("dry run: {approved} auto-approved, {held} held for human, {rejected} rejected (nothing was sent)");
    if let Some(c) = chain {
        eprintln!("audit head: {}", c.head());
    }
    Ok(())
}

fn verify(path: &Path, expect_head: Option<&str>) -> Result<(), String> {
    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let s = audit::verify(BufReader::new(f), expect_head)
        .map_err(|e| format!("audit log INVALID: {e}"))?;
    println!("audit log OK: {} entries, head {}", s.entries, s.head);
    Ok(())
}

fn malformed_record() -> Record {
    Record {
        verdict: Some(Verdict::Reject.to_string()),
        reasons: vec!["malformed_request".into()],
        ..Record::default()
    }
}
