# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
