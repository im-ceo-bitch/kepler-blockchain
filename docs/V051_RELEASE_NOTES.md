# Spider Chain v0.5.1 — BFT liveness and architecture gate

This is an **incremental safety checkpoint** on top of v0.5.0, not a functional consensus release.

## New

- `tools/bft_liveness_gate_v051.py`: exhaustive weighted quorum intersection model, explicit two-signer boundary, first-prevote permanent-height-lock deadlock witness, and precommit-lock design prerequisites. Python 3 standard library only.
- `tests/bft_liveness_gate_v051.rs`: invokes the model as part of `cargo test --all-targets` in the existing ZIP Installer. No new workflow required.
- `docs/SPIDERBFT_PHASE2_DESIGN_V051.md`: reviewed architecture *draft* specifying safe state-machine work items and the mainnet gate.

## Important findings

Current Rust `VoteGuard` persists the first `prevote` candidate hash at a height. An all-honest 2–2 first-round split cannot recover in later rounds because no validator is permitted to sign a different candidate. A timeout certificate **alone** does not solve this. Treat a live validator rollout on the current mechanism as **blocked**.

## Validation limits

- Python model can be executed in the authoring environment and is required to exit cleanly. The existing Rust modules are left unchanged to prevent introducing an uncompiled consensus-engine regression.
- Rust compilation and integration tests must still pass in GitHub's verified staging workflow before installation. No Rust toolchain was available locally.
- The model is abstract and does not prove that any Rust consensus implementation is safe. In fact, it demonstrates a current liveness defect requiring architecture work.

## CI commands

```sh
python3 tools/bft_liveness_gate_v051.py
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

## Deployment

Replace any failed root `spider-update.zip` with this cumulative ZIP; use the existing `.github/workflows/spider-upgrade.yml`. Do not change workflow YAML or touch real assets. A green installer verifies CI checks **only**; no live autonomous consensus, validator staking, contract VM or supported USDT is delivered in this release.
