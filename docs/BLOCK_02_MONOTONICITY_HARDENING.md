# Spider Chain Block 02 — consensus signing/replay hardening

Status: **RESEARCH / CI CANDIDATE — BLOCK 02 NOT PRODUCTION-COMPLETE**.
This document is part of the cumulative root-level `spider-update.zip`, over
`kepler-blockchain-main 3.zip`. All previous fixes are included. It does not
alter the SHA-256-protected Block 1 code or wire format and does not modify the
public node to activate research finality.

## New fail-closed behavior

1. **Monotonic durable vote watermark:** on opening the safe signer, and before
   each new Phase-2 signature, validate all recorded vote intents and derive the
   maximum `(height, round)`. No new `prevote` or `precommit` may be created for
   an older slot. Replaying a previously reserved same-step signature remains
   permitted, with byte-for-byte journal checking. A future `prevote` therefore
   prevents a newly issued historical `precommit`, even with a valid QC.
2. **Historical timeout replay:** before a research peer starts, validate every
   timeout reservation's filename, expected height/round, file type, size and
   canonical signing bytes. Prior-round corruption is no longer ignored after
   the node has advanced rounds.
3. **Stale finalized evidence:** an already-finalized height accepts only an
   identical copy of its previously authenticated evidence as an idempotent
   replay. Alternate/forged certificates with a matching block hash are
   rejected, rather than classified as valid duplicates.
4. **New Rust regression tests:** stale-round watermark across restart,
   backdated precommit prohibition, height overflow in saved vote journals,
   historic timeout corruption after round change, forged stale certificates.

## CI acceptance criteria

The existing ZIP Installer must stage all files in this archive, confirm the
Block 1 immutable manifest, and run the **real Rust** checks before committing.

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
python3 research/block23_completion_audit.py
```

After successful compilation, independently execute the native multi-process
validator tests and examine the full logs. Zero failures in the local tests
will only validate their tested model. This archive was assembled without a
local Rust toolchain; static analysis or Python simulation is not proof of
Rust compilation, cross-round BFT safety, or production readiness.

## Acceptance gates still open

- A full competing-proposal/view-change state machine, valid-round proof
  transfer, lock handling for **multiple different block values** and
  independent proof that conflicting finality cannot occur with <=1/3
  Byzantine voting power.
- Integration of independently verified BFT certificates into the real node
  and P2P sync, cross-host authenticated transport and non-demo signing keys.
- Byzantine fault injection and multi-host testnet evidence, resource limits,
  epoch changes/validator set rotation, formal review and independent audit.

**Do not use this branch with real balances, SPD transfers, or stablecoins.**
