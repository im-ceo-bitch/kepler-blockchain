# v0.5.2 — NIL votes & signed round evidence (research)

This cumulative update was generated from v0.5.1, preserving the existing consensus and monetary-path Rust modules other than adding an isolated `bft_phase2` export in `src/lib.rs`. No GitHub workflows or dependencies were changed.

**Added:** `src/bft_phase2.rs`, `tests/bft_phase2_v052.rs`, `tests/bft_phase2_model_gate_v052.rs`, `tools/bft_phase2_model_v052.py`, `docs/SPIDERBFT_PHASE2_V052.md`.

**Intentionally not enabled:** autonomous validator operation, blockchain finality, mainnet SPD, true USDT, VM, inter-chain bridging and public-network exposure.

**Verification transparency:** source syntax/compilation and `cargo` integration tests must be checked in GitHub CI; the build environment used to prepare this archive has no Rust toolchain or outbound network access. The independent Python model was run locally.
