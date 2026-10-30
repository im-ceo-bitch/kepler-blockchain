# SpiderBFT Block 2 — certified replay store (candidate, not closure)

**Status:** research implementation; no live consensus finality; **not for real SPD, USDT, or public validators**.

## Precisely what was implemented

- `src/finality_gate.rs`: `FinalityEvidence` combines one authenticated signed proposal, a >2/3 weighted Phase-2 prevote QC and a >2/3 weighted Phase-2 precommit QC for **the same chain, genesis, validator set, height, round and block hash**. Every signature is independently reverified. NIL votes, duplicate signers and invalid signatures fail.
- The candidate is executed on a cloned ledger before the block can be published. Changes to its state root or transactions invalidate the proposal.
- `FinalityJournal` writes the **block and both QCs in a single bounded serialized record**, `fsync`s it, renames the staging record and syncs its directory before updating the in-memory ledger. It replays and reverifies every record on restart.
- The store has an exclusive local `LOCK`; an unexpected file, incomplete staging record, altered genesis or validator set, a missing block height or malformed evidence makes restart fail closed. After an unclean crash, an operator must verify the process has stopped before removing a stale lock. External deletion/rollback of the entire journal cannot be detected without independently anchored checkpoints.
- `tests/finality_gate_block2.rs`: positive two-height test and negative tests for insufficient quorum, fake signatures, duplicated signatures, NIL/precommit mismatch, manipulated state root, corrupt persistence and stale staging.

## Deliberate limits and outstanding requirements

**This module does not itself produce votes, collect votes over the P2P network, choose leaders, run timers or prove consensus safety.** It is a separate experimental journal; it does **not** enable remote `Submit`, affect existing `LocalNode`, or replace production storage. Do not treat an evidence bundle from a test fixture as economic finality.

Block 2 cannot be closed until a single production-grade validator state machine is attached to authenticated real-network peers, voting and storage; includes secure lock/unlock rules across rounds, NIL votes, timeout recovery, independently verified multi-height consensus on four isolated Rust processes and safety/liveness model checks; and passes independent review. A green Cargo check or successful two-height *evidence replay* is not this acceptance.

## Commands for final candidate validation in GitHub Actions

```
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

Run the four-process test `research/phase2_native_process_test.py` against a compiled `spider-bft-phase2-peer` binary as supplemental evidence; that test uses public deterministic keys and does not check live finality. Do not close Block 2 on its success alone.

## Source-of-truth rule

This patch was created against the most recent locally reconstructed cumulative project with the Block 1 SHA manifest passing. Its ZIP excludes all `.github` content and is intended for the existing `spider-upgrade.yml` which must verify build and tests **before** updating `main`. New code requires that CI succeeds on the exact staged tree. A failed CI must leave `main` unchanged.
