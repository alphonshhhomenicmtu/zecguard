//! End-to-end tests of the `zecguard` binary.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, missing_docs)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const NOW: &str = "1800000000";

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("zecguard-cli-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    let _ = std::fs::remove_file(&p);
    p
}

fn zecguard(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zecguard"))
        .args(args)
        .output()
        .unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn validate_accepts_example_policy() {
    let out = zecguard(&[
        "policy",
        "validate",
        s(&fixtures().join("policy.toml")),
        "--now",
        NOW,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("policy OK"));
}

#[test]
fn validate_refuses_bad_policy() {
    let bad = scratch("zero-cap.toml");
    let text = std::fs::read_to_string(fixtures().join("policy.toml"))
        .unwrap()
        .replace("daily_zat = 50_000_000", "daily_zat = 0");
    std::fs::write(&bad, text).unwrap();
    let out = zecguard(&["policy", "validate", s(&bad), "--now", NOW]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("guard will not start"), "{err}");
    assert!(err.contains("caps.daily_zat"), "{err}");
}

#[test]
fn validate_refuses_expired_policy() {
    let out = zecguard(&[
        "policy",
        "validate",
        s(&fixtures().join("policy.toml")),
        "--now",
        "1820000000",
    ]);
    assert!(!out.status.success());
}

#[test]
fn evaluate_dry_run_then_verify_audit_log() {
    let log = scratch("audit.jsonl");
    let out = zecguard(&[
        "evaluate",
        "--policy",
        s(&fixtures().join("policy.toml")),
        "--requests",
        s(&fixtures().join("requests.json")),
        "--now",
        NOW,
        "--audit-out",
        s(&log),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let verdicts: Vec<String> = stdout
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v.pointer("/evaluation/verdict")
                .or_else(|| v.get("verdict"))
                .and_then(|x| x.as_str())
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        verdicts,
        [
            "auto_approve",   // clean small payment
            "reject",         // retry of the same invoice
            "hold_for_human", // above the 0.05 ZEC threshold
            "hold_for_human", // injected memo
            "reject",         // recipient not on the allowlist
            "auto_approve",   // clean ZIP-321 request
            "reject",         // multi-payment ZIP-321 request
            "reject",         // u64::MAX amount
        ]
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("2 auto-approved, 2 held for human, 4 rejected"),
        "{stderr}"
    );

    let head = stderr
        .lines()
        .find_map(|l| l.strip_prefix("audit head: "))
        .unwrap()
        .to_owned();
    let ok = zecguard(&["audit", "verify", s(&log), "--expect-head", &head]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("8 entries"));

    // Tamper with one decision: the chain must break.
    let tampered = scratch("tampered.jsonl");
    let text = std::fs::read_to_string(&log).unwrap().replacen(
        "\"verdict\":\"reject\"",
        "\"verdict\":\"auto_approve\"",
        1,
    );
    std::fs::write(&tampered, text).unwrap();
    let bad = zecguard(&["audit", "verify", s(&tampered)]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("INVALID"));

    // Truncation passes alone but fails against the anchored head.
    let truncated = scratch("truncated.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    let kept: Vec<&str> = text.lines().take(5).collect();
    std::fs::write(&truncated, format!("{}\n", kept.join("\n"))).unwrap();
    assert!(zecguard(&["audit", "verify", s(&truncated)])
        .status
        .success());
    assert!(
        !zecguard(&["audit", "verify", s(&truncated), "--expect-head", &head])
            .status
            .success()
    );

    // The audit log is append-only: evaluate refuses to overwrite it.
    let again = zecguard(&[
        "evaluate",
        "--policy",
        s(&fixtures().join("policy.toml")),
        "--requests",
        s(&fixtures().join("requests.json")),
        "--now",
        NOW,
        "--audit-out",
        s(&log),
    ]);
    assert!(!again.status.success());
}
