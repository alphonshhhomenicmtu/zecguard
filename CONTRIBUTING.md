# Contributing to ZecGuard

Thanks for taking the time to look. ZecGuard sits in front of people's money,
so the bar for changes is "obviously correct and tested", not "seems to work".
These guidelines follow the conventions used in
[librustzcash](https://github.com/zcash/librustzcash), so that code here can
move upstream easily and reviewers who know that repository feel at home.

## Before you write code

- **Open an issue first** for anything larger than a typo or a one-line fix.
  Describe the problem, not just the patch. For policy or threat-model changes,
  say which threat in `THREAT_MODEL.md` the change addresses.
- **Security issues:** do not open a public issue. Use GitHub's private
  vulnerability reporting on this repository, and include a fixture or steps
  that reproduce the problem.

## Pull requests

- One logical change per PR. Refactors go in their own PR or their own commit,
  ahead of the behavior change that depends on them.
- Every behavior change comes with tests. Every new rejection path comes with
  an adversarial fixture in `fixtures/adversarial.json` that names the expected
  reason code.
- Do not weaken an existing fixture to make a test pass. If a fixture is wrong,
  explain why in the PR description.
- Keep the history reviewable. During review, address feedback with new
  commits (`git commit --fixup` is fine) rather than force-pushing a rewritten
  branch. We squash fixups before merge.
- Update the `CHANGELOG.md` of every crate you change, under `## [Unreleased]`,
  using the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) headings
  (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`). Public API
  changes must be listed explicitly.

## Commit messages

- Summary line in the imperative mood, at most 72 characters, prefixed with
  the crate or area it touches:
  `zecguard-policy: Reject ZIP-321 URIs with indexed parameters`.
- Leave a blank line, then explain **why** the change is needed. The diff
  already shows what changed.
- Reference issues with `Closes #N` or `Part of #N`.

## Code style

- `cargo fmt --all` with the default configuration. CI runs `--check`.
- `cargo clippy --all-targets -- -D warnings` must be clean. The workspace
  denies `clippy::arithmetic_side_effects` and
  `clippy::cast_possible_truncation`; do not silence them in library code.
  Use `checked_*` arithmetic and `TryFrom`.
- No `unsafe`. The workspace sets `unsafe_code = "forbid"`.
- No `unwrap()`, `expect()` or `panic!` in library code paths. Return a typed
  error (we use `thiserror`) and let the engine turn it into a `Reject`.
- Amounts are `Zatoshis`, never floats and never bare `u64` in public APIs.
- Every public item has a doc comment. Module docs explain the "why", including
  what the module deliberately does **not** do.
- Fail closed. If a new check cannot reach a decision, the answer is `Reject`
  (or `HoldForHuman` if a person can resolve it), never `AutoApprove`.
- Dependencies: prefer published librustzcash crates (`zcash_address`,
  `zip321`, `zcash_keys`) over reimplementing Zcash formats. Any new
  third-party dependency needs a line in the PR explaining why.

## Testing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

- Unit tests live next to the code in `#[cfg(test)]` modules.
- Cross-module behavior lives in `crates/*/tests/`.
- Property tests use `proptest`. If proptest finds a failure, commit the
  generated `*.proptest-regressions` file along with the fix.

## Minimum supported Rust version

The MSRV is Rust 1.85 and is checked in CI. Raising it is a breaking change and
must be noted in the changelog.

## Licensing

By contributing, you agree that your work is dual-licensed under
Apache-2.0 OR MIT, at the user's option, without any additional terms or
conditions.
