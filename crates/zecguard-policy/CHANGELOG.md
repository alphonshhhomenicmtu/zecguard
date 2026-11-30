# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- `zip321::parse` now refuses parameter names that are not lowercase ASCII
  (`Amount`, `ADDRESS`, `REQ-x`), percent-decodes and checks the values of
  unknown optional parameters, and refuses a raw `?` or `=` inside any value.
  Closes parser differentials against case-folding or lenient wallets.
- `Policy::validate` refuses `hold.ttl_secs > idempotency.ttl_secs`.
- `Engine::evaluate` rejects a proposal whose fingerprint matches a pending
  hold (`Reason::AlreadyHeld`), as defense in depth.
- `Engine::confirm` re-checks rolling spend caps and payment counts at
  confirmation time and fails closed with `HoldError::CapExceeded` (the hold
  stays pending). A confirmed hold's reservation moves to the confirmation
  time (`Ledger::retime`).

### Added
- `Ledger::totals_excluding` and `Ledger::retime`.
- 11 `malformed_zip321` adversarial fixtures for the cases above.

## [0.1.0-preview.1] - 2026-11-30

Milestone 1 preview for Zcash Community Grants issue #608.

### Added
- `amount::Zatoshis`: checked `u64` zatoshi type capped at 21M ZEC, with a strict
  decimal ZEC parser.
- `address::ShieldedAddress`: structural validation of Sapling (Bech32) and
  Unified (Bech32m) addresses; transparent and TEX recipients are refused.
- `policy::Policy`: TOML/JSON loader with strict validation and refuse-to-start
  semantics.
- `text`: screening of memos and other untrusted text (reject hidden
  characters and key material; hold on injection patterns).
- `zip321::parse`: strict single-payment ZIP-321 parser for untrusted input.
- `idempotency`: SHA-256 proposal fingerprints in a TTL- and capacity-bounded
  store.
- `ledger`: rolling hourly/daily spend and count accounting, plus a proposal
  velocity counter.
- `engine::Engine`: the fail-closed decision engine with a human-hold queue.
- `audit`: append-only SHA-256 hash-chained JSONL log and verifier.
