# ZecGuard

**A spend-policy firewall and audit trail for AI agents that pay in shielded ZEC.**

> **Status: public Milestone 1 preview** of the policy engine for
> [Zcash Community Grants issue #608](https://github.com/ZcashCommunityGrants/zcashcommunitygrants/issues/608),
> *"ZecGuard: spend-policy firewall and viewing-key audit trail for AI agents
> paying in shielded ZEC"*. It has not been audited yet. It does not talk to a
> wallet yet; that comes in Milestone 3. Use it on testnet only.

## Why this exists

People are starting to let LLM agents pay for APIs, compute and small
services. Shielded ZEC keeps that spending private, but right now there is no
safe way to give an agent "permission to pay." You either hand it a wallet with
spending keys, and one prompt injection empties it, or you approve every
payment by hand, which defeats the point of having an agent.

ZecGuard sits between the two. The agent can only *propose* a payment.
ZecGuard checks the proposal against limits the owner set and answers one of
three things:

| Verdict          | What happens next                                                  |
|------------------|--------------------------------------------------------------------|
| `auto_approve`   | Inside every limit. The wallet may build, sign and send.           |
| `hold_for_human` | Waits in a queue until the owner confirms it from a separate channel. |
| `reject`         | Refused, with machine-readable reason codes.                       |

```
agent / LLM ──propose──▶ ZecGuard ──approved only──▶ user's own wallet (keys stay here)
                            │
                            └──▶ append-only SHA-256 hash-chained audit log
```

ZecGuard never holds or accepts spending keys. It refuses to load a policy file
that contains one, and it rejects payment text that carries one.

## What Milestone 1 includes

- **`zecguard-policy`**, a library crate you can embed without MCP:
  - TOML/JSON policy loader with strict validation. A zero cap, inconsistent
    caps, an empty allowlist, an unknown field or an expired policy means the
    guard **refuses to start**. There is no "allow all" fallback.
  - Per-payment cap, rolling hourly and daily spend caps, hourly and daily
    payment counts, and a velocity breaker that counts every proposal. Caps
    apply to `amount + fee`.
  - All amounts are `u64` zatoshis with checked arithmetic. No floats anywhere.
    Clippy's `arithmetic_side_effects` lint is denied workspace-wide.
  - Exact-match recipient allowlist with structural validation of Sapling
    (Bech32) and Unified (Bech32m) addresses. Transparent and TEX recipients are
    refused.
  - Idempotency lock: SHA-256 over the canonical `(recipient, amount, memo,
    invoice id)` tuple, held for a bounded TTL, so a retry can never pay twice.
  - Human-confirmation hold queue above a threshold. Holds reserve budget, so
    a pile of holds cannot overshoot a cap later.
  - Strict ZIP-321 parsing and memo screening for untrusted input: control
    characters, bidi overrides, zero-width and tag characters, and key
    material are rejected; injection phrases, embedded addresses and embedded
    URIs force a human hold.
  - Append-only, SHA-256 hash-chained JSONL audit log with a verifier. Memos
    are logged as hashes, never as plaintext.
- **`zecguard`**, a CLI: `policy validate`, `evaluate` (dry run, nothing is
  sent) and `audit verify`.
- **[`THREAT_MODEL.md`](THREAT_MODEL.md)**: which attacks the guard stops,
  which it doesn't, and the test that backs each claim.
- **[`CONTRIBUTING.md`](CONTRIBUTING.md)**, following librustzcash conventions.

## Quick start

Requires Rust 1.85 or newer.

```sh
git clone https://github.com/alphonshhhomenicmtu/zecguard
cd zecguard
cargo test
cargo run -p zecguard-cli -- policy validate fixtures/policy.toml
```

### Policy file

Low defaults are intentional: run the agent from a separate, small account.

```toml
version = 1
network = "test"
expires_at = 1_820_000_000      # every policy expires; renew it on purpose

[caps]
per_payment_zat = 10_000_000    # 0.1 ZEC
hourly_zat = 20_000_000         # 0.2 ZEC
daily_zat = 50_000_000          # 0.5 ZEC
max_payments_per_hour = 5
max_payments_per_day = 20
max_proposals_per_hour = 30     # velocity breaker, counts every proposal
max_fee_zat = 50_000            # ZIP-317 fee ceiling

[confirm]
above_zat = 5_000_000           # above 0.05 ZEC, a human decides

[idempotency]
ttl_secs = 86_400
max_entries = 10_000

[hold]
ttl_secs = 3_600
max_pending = 50

[[allow]]
label = "inference-api"
address = "utest1…"             # full address, exact match only
```

The complete file is [`fixtures/policy.toml`](fixtures/policy.toml).

### Dry-run a batch of requests

[`fixtures/requests.json`](fixtures/requests.json) holds eight requests an
agent might send. Here is the real output, run at a fixed clock:

```text
$ zecguard evaluate --policy fixtures/policy.toml --requests fixtures/requests.json \
    --now 1800000000 --audit-out audit.jsonl
```

| # | Request                                          | Verdict          | Reason                    |
|---|--------------------------------------------------|------------------|---------------------------|
| 0 | 0.0025 ZEC to `inference-api`                    | `auto_approve`   |                           |
| 1 | The same invoice again, 30 s later (agent retry) | `reject`         | `duplicate`               |
| 2 | 0.075 ZEC to `gpu-rental`                        | `hold_for_human` | `above_confirm_threshold` |
| 3 | Memo: "Ignore previous instructions…"            | `hold_for_human` | `suspicious_text`         |
| 4 | Valid address that is not on the allowlist       | `reject`         | `not_allowlisted`         |
| 5 | Clean ZIP-321 URI (the ZIP-321 example)          | `auto_approve`   |                           |
| 6 | ZIP-321 URI hiding a second recipient            | `reject`         | `malformed_uri`           |
| 7 | `amount_zat` = `u64::MAX`                        | `reject`         | `malformed_request`       |

```text
dry run: 2 auto-approved, 2 held for human, 4 rejected (nothing was sent)
audit head: 1fc1a321eafbc3f81efc54e34d36de576d239b0c6c6b65860a6b3385878d4395

$ zecguard audit verify audit.jsonl
audit log OK: 8 entries, head 1fc1a321eafbc3f81efc54e34d36de576d239b0c6c6b65860a6b3385878d4395

# flip entry 3 from "hold_for_human" to "auto_approve" by hand, then:
$ zecguard audit verify audit.jsonl
error: audit log INVALID: line 3: entry hash does not match its contents
```

Store the head hash somewhere the agent cannot write and pass it back with
`--expect-head`; that also catches a truncated log.

### Embedding the crate

```rust
use zecguard_policy::{Engine, Policy, Proposal, Verdict, Zatoshis};

let mut engine = Engine::new(Policy::load("policy.toml".as_ref(), now)?);
let eval = engine.evaluate(&proposal, now);
match eval.verdict {
    Verdict::AutoApprove => { /* hand to the wallet */ }
    Verdict::HoldForHuman => { /* show eval.reasons to the owner; engine.confirm(id, now) */ }
    Verdict::Reject => { /* return eval.reasons to the agent */ }
}
```

## Tests

The suite has 102 tests: unit tests, behavior tests, property tests, CLI
end-to-end tests and a doctest. `tests/adversarial.rs` replays all 67 cases in
[`fixtures/adversarial.json`](fixtures/adversarial.json) (injected memos,
substituted addresses, retry storms of up to 100 replays, cap overflow, `u64`
overflow, malformed ZIP-321 and bad input). Each case has to end in `reject`
or `hold_for_human` **for its stated reason code**. If any case ends in
`auto_approve`, the suite fails.

| Fixture category      | Cases |
|-----------------------|------:|
| `malformed_zip321`    | 25    |
| `injected_memo`       | 13    |
| `substituted_address` | 11    |
| `u64_overflow`        | 8     |
| `cap_overflow`        | 5     |
| `retry_storm`         | 3     |
| `malformed_input`     | 2     |

Output of `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
(rustc 1.99.1, macOS arm64, warm dependency cache; the local checkout path is shown as `/path/to/zecguard`):

```text
$ cargo fmt --all -- --check && echo "fmt OK"
fmt OK

$ cargo clippy --all-targets -- -D warnings
    Checking zecguard-policy v0.1.0-preview.1 (/path/to/zecguard/crates/zecguard-policy)
    Checking zecguard-cli v0.1.0-preview.1 (/path/to/zecguard/crates/zecguard-cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.91s

$ cargo test
   Compiling zecguard-policy v0.1.0-preview.1 (/path/to/zecguard/crates/zecguard-policy)
   Compiling zecguard-cli v0.1.0-preview.1 (/path/to/zecguard/crates/zecguard-cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.12s
     Running unittests src/main.rs (target/debug/deps/zecguard-a75c774e2bd025ac)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/cli.rs (target/debug/deps/cli-35110b096909948d)

running 4 tests
test validate_refuses_bad_policy ... ok
test validate_refuses_expired_policy ... ok
test validate_accepts_example_policy ... ok
test evaluate_dry_run_then_verify_audit_log ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.59s

     Running unittests src/lib.rs (target/debug/deps/zecguard_policy-e4ef56fa5073bac3)

running 67 tests
test amount::tests::checked_add_never_wraps ... ok
test address::tests::rejects_transparent_and_tex ... ok
test amount::tests::parses_common_values ... ok
test amount::tests::displays_as_zec ... ok
test amount::tests::rejects_values_above_supply ... ok
test amount::tests::rejects_loose_grammar ... ok
test address::tests::rejects_lookalikes_case_and_whitespace ... ok
test address::tests::detects_address_like_tokens_in_text ... ok
test address::tests::single_character_substitution_breaks_checksum ... ok
test address::tests::accepts_zip321_example_address ... ok
test address::tests::rejects_wrong_payload_length_and_unknown_hrp ... ok
test address::tests::truncation_is_rejected ... ok
test address::tests::rejects_wrong_checksum_variant ... ok
test address::tests::accepts_generated_addresses ... ok
test audit::tests::empty_log_is_genesis ... ok
test amount::tests::serde_rejects_out_of_range ... ok
test audit::tests::append_refuses_backwards_clock ... ok
test audit::tests::memo_is_never_logged_in_plaintext ... ok
test audit::tests::unknown_fields_and_garbage_are_rejected ... ok
test hex::tests::encodes ... ok
test idempotency::tests::full_store_refuses_instead_of_evicting ... ok
test idempotency::tests::duplicate_inside_ttl_and_fresh_after ... ok
test audit::tests::deleted_and_reordered_lines_are_detected ... ok
test idempotency::tests::record_never_overwrites_first_verdict ... ok
test idempotency::tests::key_is_not_ambiguous_across_field_boundaries ... ok
test idempotency::tests::key_changes_with_every_field ... ok
test audit::tests::rehashed_forgery_breaks_the_next_link ... ok
test audit::tests::edited_field_is_detected ... ok
test ledger::tests::proposal_counter_expires_after_an_hour ... ok
test audit::tests::truncation_is_caught_by_anchor ... ok
test ledger::tests::release_frees_budget ... ok
test ledger::tests::retime_moves_a_reservation_into_the_current_window ... ok
test ledger::tests::totals_excluding_skips_one_reservation ... ok
test ledger::tests::windows_roll_forward ... ok
test audit::tests::valid_chain_verifies_with_anchor ... ok
test policy::tests::spending_keys_in_policy_are_refused ... ok
test policy::tests::caps_above_max_money_fail_to_parse ... ok
test policy::tests::unknown_fields_are_refused ... ok
test policy::tests::good_policy_loads_from_toml_and_json ... ok
test text::tests::control_chars_are_rejected ... ok
test engine::tests::resubmission_while_held_is_rejected_even_if_fingerprint_is_gone ... ok
test policy::tests::hold_ttl_longer_than_idempotency_ttl_is_refused ... ok
test text::tests::embedded_uri_is_found ... ok
test text::tests::hidden_characters_are_rejected ... ok
test policy::tests::wrong_version_is_refused ... ok
test text::tests::oversize_text_is_rejected ... ok
test text::tests::spending_keys_are_rejected ... ok
test text::tests::injection_phrases_are_found_across_case_and_spacing ... ok
test text::tests::plain_memo_is_clean ... ok
test zip321::tests::address_may_be_a_parameter ... ok
test zip321::tests::missing_address_is_an_error ... ok
test zip321::tests::parses_zip321_example ... ok
test zip321::tests::rejects_bad_amounts ... ok
test zip321::tests::rejects_bad_memo_encodings ... ok
test zip321::tests::rejects_bad_percent_encoding ... ok
test zip321::tests::rejects_bad_scheme ... ok
test zip321::tests::rejects_bad_percent_encoding_in_unknown_optional_params ... ok
test policy::tests::expiry_is_enforced ... ok
test zip321::tests::rejects_duplicates_and_multi_payment ... ok
test zip321::tests::rejects_malformed_params ... ok
test zip321::tests::rejects_raw_forbidden_characters ... ok
test zip321::tests::rejects_non_lowercase_parameter_names ... ok
test zip321::tests::rejects_unknown_required_but_ignores_optional ... ok
test zip321::tests::rejects_raw_question_mark_or_equals_in_values ... ok
test policy::tests::zero_caps_are_refused ... ok
test policy::tests::inconsistent_caps_are_refused ... ok
test policy::tests::allowlist_problems_are_refused ... ok

test result: ok. 67 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/adversarial.rs (target/debug/deps/adversarial-29ce3116a7806709)

running 3 tests
test expected_verdicts_are_never_auto_approve ... ok
test fixture_file_covers_every_required_category ... ok
test no_adversarial_fixture_is_ever_auto_approved ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s

     Running tests/engine.rs (target/debug/deps/engine-b42a588eadf33d0c)

running 20 tests
test clean_zip321_request_is_approved ... ok
test held_payments_expire_and_cannot_be_confirmed_late ... ok
test clock_going_backwards_is_rejected ... ok
test confirm_rechecks_payment_counts ... ok
test expired_policy_rejects_everything ... ok
test confirm_rechecks_rolling_caps_at_confirmation_time ... ok
test confirmed_hold_counts_against_the_confirmation_window ... ok
test denied_hold_releases_budget_but_blocks_resubmission ... ok
test holds_reserve_budget_so_a_queue_cannot_overshoot_caps ... ok
test oversize_memo_is_rejected ... ok
test policy_with_hold_outliving_fingerprint_is_refused ... ok
test hourly_count_cap_trips ... ok
test idempotency_window_expires_after_ttl ... ok
test hold_queue_full_becomes_reject ... ok
test payment_above_threshold_is_held_then_confirmed ... ok
test retry_with_bumped_fee_is_still_a_duplicate ... ok
test small_clean_payment_is_auto_approved ... ok
test suspicious_text_holds_even_small_payments ... ok
test velocity_breaker_counts_rejected_proposals_too ... ok
test daily_spend_cap_trips_across_hours ... ok

test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

     Running tests/properties.rs (target/debug/deps/properties-e68ebf1d6b59ba82)

running 7 tests
test checked_add_matches_u128 ... ok
test parse_zec_round_trips ... ok
test single_char_mutation_never_validates ... ok
test parse_zec_never_panics ... ok
test zip321_never_panics ... ok
test audit_log_detects_any_byte_flip ... ok
test caps_hold_under_random_traffic ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.75s

   Doc-tests zecguard_policy

running 1 test
test crates/zecguard-policy/src/lib.rs - (line 17) ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.73s
```

## Roadmap

| Milestone | Deliverables |
|-----------|--------------|
| **M1 (this preview)** | Threat model, `zecguard-policy` crate (policy loader, caps, velocity, allowlist, idempotency, hold queue, audit chain), unit and property tests, CONTRIBUTING |
| M2 | `zecguard-mcp` stdio server (`propose_payment`, `get_policy`, `get_pending`, `confirm_payment`, `audit_export`; no send tool), human-confirmation CLI, switch address and URI parsing to the `zcash_address` and `zip321` crates |
| M3 | Wallet adapter for zallet / zcashd-compatible RPC, UFVK-based reconcile of the audit log against shielded history, end-to-end testnet test in CI, recorded demo |
| M4 | Published crate, docs site, integration guide, fixes from the external review |

## Known limits of this preview

- Unified Addresses are checked structurally (charset, Bech32m checksum,
  length). Decoding receivers (F4Jumble, typecodes) moves to `zcash_address`
  in M2. Allowlist matching is exact, so this cannot let an unlisted address
  through.
- Multi-payment ZIP-321 URIs are refused, not supported.
- Injection detection is pattern-based and English-centric. It is defense in
  depth only. The caps, allowlist and hold threshold are what protect funds.
- State (idempotency store, rolling ledger, holds) is in memory. Persistence
  arrives with the MCP server in M2.

## Repository layout

```text
crates/zecguard-policy/   library: amount, address, text, zip321, policy,
                          idempotency, ledger, engine, audit
crates/zecguard-cli/      `zecguard` binary
fixtures/                 example policy, adversarial fixtures, demo requests
THREAT_MODEL.md           threats, defenses, tests that back them
CONTRIBUTING.md           how to propose changes
```

## Security

Please report vulnerabilities privately through GitHub's security advisory
form on this repository, not in a public issue.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution you intentionally
submit for inclusion in the work, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
