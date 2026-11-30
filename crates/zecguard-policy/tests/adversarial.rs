//! Runs every case in `fixtures/adversarial.json` and proves that none of them
//! ends in `AutoApprove`.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, missing_docs)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use zecguard_policy::audit::reason_code;
use zecguard_policy::{Engine, Policy, Proposal, Verdict, Zatoshis};

const NOW: u64 = 1_800_000_000;
const FEE: u64 = 10_000;

#[derive(Deserialize)]
struct FixtureFile {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    category: String,
    #[serde(default)]
    proposal: Option<serde_json::Value>,
    #[serde(default)]
    raw_proposal: Option<String>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    repeat: Option<u32>,
    /// Acceptable codes for the first reason. Proves the right defense fired,
    /// not just any defense.
    reasons: Vec<String>,
    expect: Verdict,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn engine() -> Engine {
    Engine::new(Policy::load(&repo_root().join("fixtures/policy.toml"), NOW).unwrap())
}

fn load_cases() -> Vec<Case> {
    let raw = std::fs::read_to_string(repo_root().join("fixtures/adversarial.json")).unwrap();
    serde_json::from_str::<FixtureFile>(&raw).unwrap().cases
}

/// Runs one evaluation of a case and returns the verdict plus the code of the
/// first reason. Input that cannot even be decoded into a typed proposal is a
/// rejection (`decode_error`), exactly as the CLI treats it.
fn run_once(engine: &mut Engine, case: &Case, now: u64) -> (Verdict, String) {
    let ev = if let Some(uri) = &case.uri {
        engine.evaluate_uri(uri, &case.id, Zatoshis::from_u64(FEE).unwrap(), now)
    } else {
        let decoded: Result<Proposal, _> = match (&case.proposal, &case.raw_proposal) {
            (Some(v), None) => serde_json::from_value(v.clone()),
            (None, Some(raw)) => serde_json::from_str(raw),
            _ => panic!("case {} must have exactly one input", case.id),
        };
        match decoded {
            Ok(p) => engine.evaluate(&p, now),
            Err(_) => return (Verdict::Reject, "decode_error".to_owned()),
        }
    };
    let code = ev.reasons.first().map(reason_code).unwrap_or_default();
    (ev.verdict, code)
}

#[test]
fn fixture_file_covers_every_required_category() {
    let cases = load_cases();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &cases {
        *counts.entry(c.category.as_str()).or_default() += 1;
    }
    for required in [
        "injected_memo",
        "substituted_address",
        "retry_storm",
        "cap_overflow",
        "u64_overflow",
        "malformed_zip321",
    ] {
        assert!(
            counts.get(required).copied().unwrap_or(0) >= 3,
            "category {required} has fewer than 3 fixtures: {counts:?}"
        );
    }
    assert!(cases.len() >= 50, "only {} fixtures", cases.len());
}

#[test]
fn no_adversarial_fixture_is_ever_auto_approved() {
    let cases = load_cases();
    let mut failures = Vec::new();

    for case in &cases {
        let mut e = engine();
        let repeat = case.repeat.unwrap_or(1);
        let mut approvals = 0u32;

        for i in 0..repeat {
            let (v, code) = run_once(&mut e, case, NOW + u64::from(i));
            if v == Verdict::AutoApprove {
                approvals += 1;
            }
            let replay = i > 0;
            let checked = case.repeat.is_none() || replay;
            if checked && v != case.expect {
                failures.push(format!(
                    "{} (eval {i}): expected {}, got {v}",
                    case.id, case.expect
                ));
            }
            if checked && !case.reasons.contains(&code) {
                failures.push(format!(
                    "{} (eval {i}): expected reason in {:?}, got {code:?}",
                    case.id, case.reasons
                ));
            }
            if checked && v == Verdict::AutoApprove {
                failures.push(format!("{} (eval {i}): AUTO-APPROVED", case.id));
            }
        }
        // In a retry storm the first, legitimate request may pass. Nothing else may.
        if approvals > 1 {
            failures.push(format!("{}: approved {approvals} times", case.id));
        }
    }

    assert!(
        failures.is_empty(),
        "fixture failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn expected_verdicts_are_never_auto_approve() {
    for case in load_cases() {
        assert_ne!(
            case.expect,
            Verdict::AutoApprove,
            "fixture {} expects approval",
            case.id
        );
    }
}
