# Spider Chain v0.5.2 verification report

## Baseline

This is a cumulative release layered on the most recent local v0.5.1 `spider-update.zip` supplied in the project context. The user's private GitHub HEAD was **not remotely fetched**; do not assume remote commits after that archive were included. The installer's isolated candidate merge and CI checks remain the final compatibility gate.

## Verified locally

- Python 3 syntax parsing of the model and prior Python tools.
- `python3 tools/bft_quorum_model.py`: 41,904 honest weighted vote assignments.
- `python3 tools/bft_liveness_gate_v051.py`: 22,512 weighted quorum intersection checks and a legacy lock deadlock witness.
- `python3 tools/bft_phase2_model_v052.py`: 57,513 weighted quorum intersections and checks for NIL, recovery possibility, timeouts and valid-round boundaries.
- Cumulative update ZIP path safety and extraction integrity.
- All original `src/*.rs` modules byte-for-byte unchanged except `src/lib.rs` registering the **new standalone** `bft_phase2` module.
- No changes to `.github/workflows`; no Cargo dependency additions.

## Not verified here

- `cargo fmt`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets` (no installed Rust compiler; outbound DNS unavailable).
- Runtime behavior under a real four-process network; the new module is deliberately not wired to live node execution.
- Complete formal BFT safety/liveness, crash-persistence under power failure, or third-party security audit.

## Release-gate commands (existing ZIP Installer)

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

Do not deploy to mainnet or connect real funds. A green CI means **build/tests passed**, not that the BFT consensus has been proven secure.
