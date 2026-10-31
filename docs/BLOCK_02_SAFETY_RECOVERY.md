# SpiderBFT Phase 2 — durable signer lock recovery

**Status: DEVELOPMENT SAFETY HARDENING, NOT A PRODUCTION RELEASE.**

This patch combines the previously uninstalled Finality Gate and native peer
with an additional `Phase2SafeSigner` around Phase-2 ballots. The prior native
peer used `Phase2VoteGuard`, which only prevented same `(height,round,step)`
conflicts. On process restart, higher-round contradictory ballots could be
signed without consulting any durable lock.

## Change

- The native research peer now uses a single-owner `Phase2SafeSigner` with an
  OS advisory file lock (Rust `File::try_lock`, stable since Rust 1.89).
- Each non-NIL precommit first persists a lock record containing a verified
  signed prevote quorum to an append-only file, then synchronizes the file and
  parent directory, before emitting a precommit signature.
- Saved records are reverified against the genesis-bound validator set on every
  signer restart. Damaged records fail closed.
- A conflicting higher-round prevote needs a verified QC for the candidate
  **strictly newer than the previous lock and strictly older than the present
  round**. The matching justification must also accompany a new conflicting
  lock record.
- A NIL prevote does not release a saved lock. The original per-slot signing
  journal still prevents double votes in the same round.
- Single-owner filesystem lock is automatically released after process crash;
  simultaneous signers pointing to the same directory are denied.

## Checks and honest limitations

The `tests/bft_safe_signer.rs` cases exercise lock persistence across reopen,
conflicting votes, valid and invalid unlocking evidence, data corruption,
identity mismatch, and single-owner contention. The existing independent
four-process test is updated to use this signing wrapper.

**This does not close Block 2.** The peer still handles only one fixed localhost
research block at round 0 with public keys. The API cannot prevent operators
from importing the same signing key into another directory or bypassing the
wrapper, and deliberate deletion of all local signing history requires an
external checkpoint to detect. The legacy `Phase2VoteGuard` remains public for
research tests. There is no authenticated production key custody, multi-height
view change, finalized epoch rotation, formal refinement proof, multi-machine
adversarial validation, or independent security audit. No real SPD/USDT funds.

This archive is accepted only if GitHub's existing installer passes `cargo fmt`,
`cargo check`, `cargo test` and Clippy, including the native multi-process test.
Rust compilation is not verified at archive creation time in the current
working environment; installer failure must be investigated, never bypassed.
