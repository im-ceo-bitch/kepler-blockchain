# Spider Chain — Block 02 bounded research pacemaker patch

**Status: BLOCK 02 NOT PRODUCTION-COMPLETE / DO NOT ENABLE FOR REAL FUNDS.**

This single cumulative `spider-update.zip` replaces the uninstalled nested
`spider-update.zip` shipped inside `kepler-blockchain-main 3.zip`. It bundles
that earlier signer/finality/catch-up patch **plus** the additions below.

## Added in this increment

- A Rust independent-process localhost research pacemaker for 4 validators.
- Signed, durable, domain-separated `SignedTimeout` messages and checked
  strictly `>2/3` weighted `TimeoutCertificate` before rotating the proposer.
- Signed NIL prevotes when a proposal is absent at timeout. These are NOT
  interpreted as votes for a block or permission to unlock a precommit lock.
- Bounded round number and re-broadcast of timeout certificates, allowing a
  delayed validator to follow the next authenticated round.
- Multi-height signed-precommit and replay path remains fail-closed.
- The experimental `FinalityEvidence` bundle now carries an ordered chain
  of weighted, signed timeout certificates for every round prior to the
  proposed block. Missing/malformed/misordered view-change history fails
  closed on append, restart, or catch-up. Round-zero evidence remains valid.
- New native regression scenario: round-zero proposer is absent but the
  remaining three validators confirm a block in round one. Old scenarios cover
  4-node agreement, 2/4 rejection, multiple heights, invalid certificates,
  corrupted lock file, restart and safe-signer contention.
- Fixed the stale audit assertion that falsely required disabled P2P to call
  `produce_block()`. New Python abstract round-change checker is independent.

## Explicit limits: why Block 02 is still open

1. **Single fixed candidate per height.** The native research fixture does
   not carry a signed `valid_round` QC across *competing* leaders or prove
   Byzantine cross-round safety when candidate values diverge.
2. Round/step pacemaker metadata is only partially durable. Vote, timeout,
   precommit lock and finalized journal are durable, but the full state
   machine is not yet one atomic crash-replayable unit.
3. Public node `spider-node` is not wired to this consensus engine; the TCP
   fixture is intentionally localhost and uses published deterministic keys.
4. No multi-host adversarial network trials, independent formal refinement
   model check, validator key HSM, epoch transitions or security audit.

## Validation / CI

Here `cargo`/`rustc` are unavailable; **Rust compilation, tests and Clippy
are not claimed as passed**. The original GitHub ZIP Installer will stage the
candidate, run `cargo fmt`, `cargo check`, `cargo test`, `cargo clippy` and
commit only if all succeed. It will NOT convert research mode into production.

Run locally:

```bash
python3 research/check_p2p_fail_closed.py
python3 research/phase2_round_change_model.py
python3 research/block23_completion_audit.py
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

Upload **only** `spider-update.zip` to the *root* of the existing repository.
The `.github/workflows/spider-upgrade.yml` installer recognizes this exact
name and expects no top-level directory in the ZIP. Do not commit a ZIP inside
another ZIP. This patch does not alter Block 1 monetary parameters or live RPC.
