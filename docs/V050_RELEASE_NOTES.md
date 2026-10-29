# Spider Chain v0.5.0 — separate-process consensus-phase harness

## Added

- Research-only CLI `bft-send-precommit <port> <validator-index> <guard-dir> <prevote-qc-json>`.
- Prevote sender emits a serialized signed vote **only after a successful send**, allowing construction of an independently signed prevote certificate.
- Precommit CLI accepts a bounded JSON certificate and validates a strict >2/3 threshold before recording the height-lock and signing.
- New Python standard-library harness `tools/bft_full_round_process.py` drives four independent, journal-backed `spider-node` receivers through proposal, prevote and precommit stages with three distinct signer processes.
- Negative coverage: 2-of-4 quorum, persistent closed journal after restart, corrupted signed evidence, and insufficient prevote certificate must fail.
- The harness is included in the Rust test suite via `tests/bft_full_round_process_v050.rs`.

## Important boundaries

- Four receiver processes are scripted; **they are not autonomously coordinated validators**.
- Known public fixture keys, local loopback TCP only, non-production signing guards.
- `ResearchPhase::CandidateCertified` is **not** a finality proof, and no code applies a block to the ledger after these votes.
- No view-change proof, byzantine network adversary model, secure remote networking, mempool fair ordering, slashing, contract VM, staking economy, or stable token issuance.
- Do not connect real funds. Mainnet needs formal safety/liveness analysis and external security audits.

## CI acceptance

Before installation `spider-upgrade.yml` is expected to run `cargo fmt`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets` in a staging tree. A successful action is mandatory before v0.5 can be considered built.

If a check fails, the previous checked-in source stays unchanged. Fix errors rather than bypassing tests.
