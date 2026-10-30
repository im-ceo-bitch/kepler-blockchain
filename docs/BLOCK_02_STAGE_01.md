# Spider Block 02 · Stage 01 — Validator round research gate

This release adds `src/bin/spider-bft-lab.rs` as a **separate executable research fixture**.
It intentionally does **not** alter the existing ledger, RPC, network, consensus, signing formats,
or the frozen Block 01 source manifest. It runs only with public, hard-coded test keys.

## What it executes

1. Builds a deterministic Genesis, candidate block, static set of four independent signing identities.
2. Selects the expected proposer, signs the candidate, and independently verifies the candidate's block transition for each participating validator.
3. Uses the existing Phase-2 NIL-capable signing and guard APIs to collect `prevote` and `precommit` messages; checks actual signed weighted certificates (>2/3 power).
4. Simulates loss of the proposer and requires a signed timeout certificate before advancing from round 0 to round 1.
5. Confirms that two of four validators cannot form a QC, and that duplicates are rejected.
6. Confirms that a research QC changes neither ledger height nor balances and that restarting signing guards does not permit conflicting votes.

Run with:

```bash
cargo run --bin spider-bft-lab
cargo test --bin spider-bft-lab
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

The existing ZIP Installer performs the last three commands before installing the source code.

## Explicit limitations

- **This is a one-process laboratory**, not autonomous distributed consensus. Its validators do not have separate network connections or persistent state machines.
- A signed certificate in this lab is **NOT** a finality guarantee. There is no block commit, independent P2P pacemaker, valid-round proposal proof, or peer catch-up here.
- Research-only votes can be replayed against their own guard journals, but the Phase2Round lock is currently in memory. Crash-safe cross-round lock recovery is **not finished**.
- The older BFT code is still present as a separate research implementation and must not be used to finalize real funds.
- Mainnet, SPD real-value transfer, USDT, Spider VM, and validator staking remain out of scope.

## Block 02 completion criteria (not yet met)

- Four **independent processes** propose, validate, vote, and commit the same next block without a controlling test script.
- Crash-safe lock/valid-round transitions, plus recoverable validator and chain state.
- Provable safety invariants under Byzantine faults, delayed and reordered messages, and conflicting candidate blocks; independently reviewed BFT specification and implementation.
- Failures and partitions do not cause double finality, and network recovery eventually restores progress under documented assumptions.
- CI demonstrates valid restart, invalid signature rejection, quorum limits and state hash equality across processes.

This stage is designed to prepare the next implementation step while keeping the already verified Block 01 implementation unchanged.

## Evidence / release control

The previously accepted Block 01 files and their 53-file SHA-256 baseline are unchanged;
the new lab executable is auto-discovered by Cargo under `src/bin/`. Its unit tests
run under `cargo test --all-targets`. Existing Python regression and baseline gates
must remain green. This release is **not accepted** until the permanent GitHub
Installer compiles the exact staged tree and all Rust tests succeed.
