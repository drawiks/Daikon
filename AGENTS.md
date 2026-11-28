# AGENTS

## Toolchain

Pinned in `rust-toolchain.toml`: `nightly-2026-11-26` (1.102.0-nightly).
Do not add `rust-version`; stable/MSRV builds are not supported.

## Checks

- `cargo fmt --all --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `bash scripts/bench-suite.sh` (throughput vs Valkey)
- `bash scripts/differential.sh <daikon_port> <valkey_port>` (byte-exact replies)
- `bash bench/memory-compare.sh [scenario]` (RSS vs Valkey)

CI is the source of truth. Local runs are only a smoke check.

## Commits

Conventional Commits, subject only. No body, no footers.

    type(scope): subject

Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `build`, `chore`.
Scopes: `protocol`, `core`, `persistence`, `commands`, `cluster`, `acl`, `wasm`,
`memory`, `ci`, `bench`, `deps`, `readme`.

## Comments

Only what the code cannot show: invariants, non-obvious constraints, one line.
No history, no phase references, no tool mentions, no TODOs.

## README

Short and factual. No marketing, no changelog, no benchmark anecdotes.
