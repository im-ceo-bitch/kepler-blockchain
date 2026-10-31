# SpiderBFT Block 02: multi-height native research acceptance

Status: **RESEARCH CANDIDATE / NOT PRODUCTION**. This update is intentionally not described as closing Block 02.

## What changed

- `spider-bft-phase2-peer` accepts an optional target height (1–16). Four independent localhost Rust processes may now agree on consecutive deterministic empty blocks in round 0, with authenticated prevote and precommit certificates for **every** height.
- A certified evidence packet carries the fully signed block proposal, >2/3 prevote QC and >2/3 precommit QC. A lagging peer independently executes and verifies the bundle in `FinalityJournal::append` before accepting it. No unverified height jump or state assignment occurs.
- Restart replays previously certified block history before resuming at the next height. Exporting historical evidence detects on-disk mutation after replay, not only at startup.
- Tests cover three heights and independent restart to a fourth height, forged certificates, duplicate evidence, laggard catch-up, and two-of-four failure.

## How CI runs

The permanent existing ZIP Installer invokes `cargo test --all-targets`, which includes `tests/bft_native_multiheight_process.rs`. That test launches the compiled `spider-bft-phase2-peer` binary through `research/phase2_multiheight_process_test.py`.

For direct invocation on a Rust machine:

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
python3 research/phase2_multiheight_process_test.py target/debug/spider-bft-phase2-peer
```

## Explicit blockers before production or declaring Block 02 closed

1. Dynamic view change/timeout and proper Tendermint-style valid-round/lock proof integration into **the live network runtime** (this test still operates in round zero).
2. Safety under conflicting proposals, partitions, byzantine behavior and validator restarts in the **same tested production implementation**, with bounded model checking or formal protocol proof.
3. Per-validator authenticated, encrypted, resource-bounded WAN networking, membership policy and private validator keys; fixture keys are public test values.
4. Real transaction mempool, ledger execution, and atomic finality connected to the user-facing node, with deterministic replay/rollback policy.
5. Reproducible Rust build and native multi-process test results from GitHub Actions, plus independent security review.

**Never use for actual funds, actual USDT, production SPD, or public mainnet.**
