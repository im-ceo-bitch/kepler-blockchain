# Spider Chain — Block 01: Core stabilization & release baseline

**Status:** candidate; requires green GitHub `verify-and-install` plus independent `rust-ci` checks. Not a public Mainnet release.

## Baseline and provenance

- User-uploaded repository: `kepler-blockchain-main.zip` (historical v0.4.4 snapshot).
- Latest available cumulative candidate: `spider-update.zip` (v0.5.2).
- Working baseline assembled by overlaying the cumulative candidate **without changing `.github/workflows/`**.
- This Block 01 patch preserves all existing `src/*.rs`, all existing Rust tests, all dependencies, and the existing install process. Only adds a small Rust test wrapper, Python stdlib validation and documentation.
- `Cargo.toml` / `Cargo.lock` remain at version 0.5.2; release versions should not be incremented merely for research/doc updates.

## Modules and trust boundaries

| Responsibility | Files | Current boundary |
|---|---|---|
| Key/address encoding | `crypto.rs`, `address.rs`, `codec.rs` | Test vectors exist, not independently audited |
| Transfer/state | `tx.rs`, `ledger.rs`, `block.rs` | Local deterministic accounting only |
| Local durable node | `storage.rs`, `node.rs` | One machine, replayable blocks, not finality |
| Local RPC | `rpc.rs` | 127.0.0.1 only; reports non-final balances |
| Research P2P | `p2p.rs`, `bft_wire.rs` | Loopback-only experimental transport |
| Legacy BFT research | `consensus.rs`, `bft_rounds.rs`, `bft_session.rs`, `bft_roundbook.rs`, `bft_proposal.rs` | Strict height-wide locking can deadlock |
| Phase-2 BFT research | `bft_phase2.rs` | Signed NIL, round-scoped votes; **not** connected to block finality |
| Process entry points | `main.rs` | Devnet/test-only CLI and fixed PUBLIC demo keys |

## Acceptance gate for Block 01

On the actual repository tree in GitHub, require all:

1. `cargo fmt --all -- --check`
2. `cargo check --locked --all-targets`
3. `cargo test --locked --all-targets` (includes independent `block1_core_gate.py` through `tests/block1_baseline.rs`)
4. `cargo clippy --locked --all-targets` (existing baseline; elevate to `-D warnings` only after warnings have been reviewed and resolved)
5. `cargo run --locked --bin spider-node -- demo`
6. Demonstrate installation with existing `.github/workflows/spider-upgrade.yml`, automatic removal of the ZIP and clean `main` branch.

If any fails, **do not mark Block 01 complete**; capture the precise log, fix only the failure and repeat. A green ZIP Installer is evidence for **the commands that actually ran**, not a security audit.

## New independent gate

`tools/block1_core_gate.py` uses **only Python's standard library** and reimplements:

- the length-prefixed, big-endian transfer signing bytes;
- transaction ID derivation;
- Bech32m address derivation/checksum for 20-byte address payloads;
- mutation tests for amount and address tampering;
- Cargo manifest / lock version consistency;
- explicit fail-closed devnet status and loopback transport markers.

It is invoked during `cargo test` by `tests/block1_baseline.rs`. This catches accidental spec drift without introducing another GitHub workflow.

## Open blockers before Block 02 / autonomous BFT

- Old `VoteGuard` cannot achieve liveness after honest 2-vs-2 splits; **do not wire it into production finality**.
- `bft_phase2.rs` is currently a research helper; it lacks a fully specified and independently assessed distributed round/lock protocol.
- No distributed finality; local block commitment is **not** finalized agreement.
- No independently reviewed validator key custody, crash consistency under adversarial disk operations, light-client proofs, or secure internet-facing transport.
- No monetary policy approved for production SPD, no genuine USDT on Spider, no production-grade $1-in-SPD price mechanism.
- Source code uses demo private keys: these are public fixtures and **must never** be funded.
- The complete security audit, formal BFT review and adversarial testnet remain hard gates before Mainnet.

## Next Block 01 completion deliverable

After green CI, consolidate BFT interfaces under a single explicit research/production boundary **without** breaking existing public fixtures; add repeatable load/recovery tests and review the source for unsafe filesystem and RPC edge cases. Only then accept Block 01 and begin autonomous validator implementation in Block 02.
