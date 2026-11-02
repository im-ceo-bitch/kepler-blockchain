# Spider Chain — Block 2 CI correction: valid-round QC after restart (2026-11-02)

## Source of CI failure

GitHub Actions `verify-and-install` reported `cargo test --test bft_reactor`:
`16 passed; 1 failed`, at `tests/bft_reactor.rs:523`, where an assertion
expected `e.proposal.round == 1` but observed `0`.

The test deliberately generated signed round-0 precommits after delivery of a
round-0 prevote quorum and then withheld only their *network delivery* during
the view change. Once communication resumed, the existing outbox re-gossiped
these durable precommits. An authentic 3-of-4 old-round precommit QC may thus
finalize the same block at round 0 even though all validators previously
advanced to round 1. Forbidding that outcome contradicts the late-finality
recovery logic; deleting historical precommits would damage recovery.

## Repair

The test now **first** checks the round-1 leader's recovered proposal before
message replay: exact original block hash, `valid_round == Some(0)`, presence
of an independently verified prevote QC and authenticated view-change chain.
It also verifies that a forged valid-round QC is rejected.

Only after these strict safety assertions does gossip resume. The finalization
must be for the **same original hash**, use genuine independently verified
FinalityEvidence, and occur in round 0 (valid late QC) or round 1 (valid new
leader proposal). The test does not accept arbitrary rounds or conflicting
hashes, and does not mock consensus or weaken certificate validation.

## Scope and installation

This is a **cumulative** ZIP: contains the previous Block 2 hardening and
>32-round patch plus this change to `tests/bft_reactor.rs`. Do not install
older ZIPs first. The ZIP installer stages code and runs full Rust checks
before committing; failing checks must halt installation.

Verified locally: ZIP integrity, fresh overlay on the supplied 2026-10-31
repository, static consistency, Python core/BFT/gateway tests where available.
**Not verified locally:** Cargo/Rust tests and Clippy (Rust toolchain unavailable,
network/DNS cannot retrieve a toolchain), and GitHub main may have diverged
from the supplied archive. Observe CI before treating the fix as accepted.
