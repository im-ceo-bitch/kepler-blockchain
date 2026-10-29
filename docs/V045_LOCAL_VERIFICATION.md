# v0.4.5 verification report (local, before upload)

Source of truth: user-uploaded `kepler-blockchain-main.zip` (v0.4.4).

- The 18 existing `src/*.rs` modules were compared byte-for-byte against the original ZIP and remain **unchanged**. Hashes in `V045_CORE_CHECKSUMS.txt`.
- `Cargo.toml` and the `spider-chain` entry in `Cargo.lock` have the same new patch version, `0.4.5`. No dependency was added or upgraded.
- Python model: **256** weighted power configurations, **1,104** eligible Byzantine fault sets, **41,904** assignments of honest validator actions. Passed. This is a small independent mathematical model of a necessary safety precondition, NOT a proof of Rust BFT correctness.
- Four-receiver orchestration: locally checked against a **fake executable implementing the same CLI shape**. Positive: 4 separate receivers. Negative: 2/4 lacks quorum; duplicate signer cannot count twice. These *orchestration* checks do not test the Rust binary.
- Python source syntax: compiled with `python3 -m py_compile`.
- **NOT YET EXECUTED HERE:** Rust compiler, `cargo check`, `cargo test`, Clippy or the smoke script with the real `spider-node` executable; this environment has no Rust toolchain/network download. GitHub ZIP Installer must run those before installing.

The release deliberately does **not** claim independent validator consensus or ledger finality. No real assets should be used.
