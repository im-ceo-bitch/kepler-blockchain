# Spider Chain — Block 01: Core stability acceptance record

**Status: Release candidate; Block 01 closes only after successful GitHub CI**. This is NOT a mainnet, a security audit, or a claim of autonomous consensus.

## Source of truth and reproducibility

- Source: latest user-uploaded `kepler-blockchain-main.zip` (not an older locally drafted release).
- Code identity: `Cargo.toml` and root `Cargo.lock` package version **0.5.2**; README, `src/lib.rs`, and CLI identify the same research snapshot.
- `docs/BLOCK_01_SHA256.txt` records the actual file hashes of the reviewed release (not obsolete hashes copied from a prior candidate). SHA-256 is a consistency check, **not an authenticated signature**.
- `tools/block1_release_gate.py` verifies the complete covered file set, content hashes, versions, source boundaries and rejects stale/missing entries.
- `tools/block1_core_gate.py` invokes this release gate as well as independent address/transaction test vectors, through existing `tests/block1_baseline.rs` during `cargo test`.
- `spider-update.zip` is generated from this snapshot, with no `.github/` paths; existing installer and CI are unchanged.

## Block 01 scope/acceptance

1. `cargo fmt --all -- --check`
2. `cargo check --locked --all-targets`
3. `cargo test --locked --all-targets` (runs Python independent vectors + release baseline)
4. `cargo clippy --locked --all-targets`
5. `cargo run --locked --bin spider-node -- demo`
6. `Spider Chain — ZIP Installer` green, archive removed; then explicitly run **Rust checks** (the installer pushes with `GITHUB_TOKEN`, which may not trigger a second workflow).
7. Revisit `/v1/status`: it must disclose `LOCAL_DEVNET_NOT_FINAL`, `consensus: false`, `real_usdt: false`.

If any step fails, do not close the block: report the exact compiler/test output, repair the tested candidate and rerun. 

## Boundary between experimental consensus and real money

- `consensus.rs`, `bft_rounds.rs`, `bft_roundbook.rs`, `bft_session.rs`, `bft_proposal.rs` and `bft_wire.rs` are **legacy/research** components. Existing height-wide locking may permanently halt after divided honest votes.
- `bft_phase2.rs` introduces NIL votes and stronger research signer rules, but does **not** prove cross-round safety/liveness and **is not integrated into finalized ledger commitment**.
- `node.rs`, `storage.rs`, `p2p.rs`, `rpc.rs` remain local development tools, with no automatic network finality. Devnet fixtures and public deterministic signing keys are not safe for real assets.
- These boundaries are explicit in source/documentation but are not compile-time-enforced capability isolation. That stronger architecture belongs to Block 02.

## Known limitations, not falsely closed

- Full adversarial review, bounded model checking, independent audits and validator remote-network security have **not** been completed.
- Actual crash recovery, durability and filesystem atomicity under malicious or power-loss conditions require fault-injection tests.
- There is no stable monetary policy, production SPD, Spider VM or genuine USDT on Spider Chain.

**Outcome of Block 01:** a version-consistent reproducible and CI-gated research baseline suitable as the starting point for Block 02; not a secure payment network.
