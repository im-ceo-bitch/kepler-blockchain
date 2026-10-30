# Spider Chain Block 01 — stable research baseline (v0.5.2)

## Changes

- Corrects root `Cargo.toml` / `Cargo.lock` from `0.4.4` to `0.5.2` to match the actually present Phase 2 research module and README.
- Synchronizes hardcoded CLI *display text* to v0.5.2; no runtime behavior, transaction encoding, cryptography, balances or consensus transitions changed.
- Recomputes release SHA-256 baseline from **current** source files and enables a strict file-set/hash audit inside the existing Python test gate.
- Documents experiment-vs-production safety boundaries and CI closure criteria.
- Leaves `.github/workflows/`, dependencies and code affecting ledger/consensus behavior unchanged.

## Required CI evidence

1. ZIP Installer `verify-and-install` is green and deletes `spider-update.zip` on commit.
2. Explicitly run `Spider Chain — Rust checks` once after install; the installer's GITHUB_TOKEN push normally will not trigger a new push workflow.
3. No finality or real-money approval is implied by either green check.

## Test limitation

Local Python gates and manifest checks can run without Rust, but are not substitutes for `cargo check`, `cargo test`, Clippy and code review. Those must be verified on the exact committed source tree.
