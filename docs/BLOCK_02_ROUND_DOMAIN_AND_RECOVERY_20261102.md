# Spider Chain — Block 2: round-domain alignment and >32 recovery gate (2026-11-02)

## Baseline and scope

Cumulative Block 2 patch for the explicitly user-provided `kepler-blockchain-main.zip` plus the prior `spider-update.zip`; **not** a statement about the live GitHub `main` branch. Only Block 2 consensus and its regression tests changed in this increment. The previous ZIP's durability, late-finality and snapshot compatibility work is retained. Source files here do not modify transaction signature formats, wire formats, validator voting power rules, or Block 3/Wallet interfaces.

## Correction

The legacy 32-round consensus stop was **three independent checks**, not one: `Reactor`, `JustifiedProposal::verify`, and `FinalityEvidence::verify`. These must agree to prevent validation disagreement. All three now use the existing signed BFT round domain (`consensus::MAX_VOTE_ROUND`, currently 1,000,000). The Reactor's dynamic vector-count checks use its *actual* round and validator count, rather than hardcoded arrays sized for 33 rounds.

This does **not** provide limitless resources: reactor snapshots are capped at 16 MiB, certified evidence records at 4 MiB, and the local transport frames at 4 MiB. With many validators or proposals, a long view-change history can hit one of those limits well before one million rounds. Fail-closed refusal on resource exhaustion is preferable to unbounded allocation or forged finality. There is still no compressed view-change proof format, pruning scheme or formally proven full liveness for a prolonged view-change storm.

## Rust acceptance scenario

Added `signed_round_changes_beyond_32_survive_restarts_and_finalize` in `tests/bft_reactor_hardening.rs`:

- Four independent, disk-backed validator reactors produce signed timeout votes for every round from 0 through 33.
- Forged/insufficient 2-of-4 timeout quorum at round 33 is refused without changing the active round.
- All four validators advance to 33, restart with the existing durable keys/state, and then advance to round 34.
- Messages are replayed in reverse order on alternating turns and duplicated by the transport emulator; validators must converge on the same height-one block.
- All certified proposals must include 34 signed, sequential view-change certificates.
- Missing round 32 or a mutated signature in its timeout certificate must invalidate finality.
- All validators reopen and independently authenticate the archived height-one finality proof.

The existing `tests/bft_reactor.rs` already includes separate-process tests for leader failure, 2+2 partitions and healing. These tests do not substitute for independent real-network fault injection or a Byzantine security proof.

## Verification and remaining production criteria

Local static/source and Python model checks can run without Rust; a **real Rust build, cargo test, rustfmt and clippy are mandatory CI gates**, and must be reported as unverified locally until those tools execute successfully. Do NOT mark Block 2 production complete merely because the 32-round stop is removed.

Next required gates: independent multi-host 4+ validator soak test with partitions and crash/recovery; hostile message fuzzing and state corruption tests; proof and journal growth under large static validator sets; durability/anti-rollback key custody; independent consensus audit and specification-to-implementation correspondence.

## Upload and install

Upload just this cumulative patch under exact name `spider-update.zip` to repository root; do not separately upload the earlier patch. The existing `Spider Chain — ZIP Installer` stages the patch and runs cargo fmt/check/test/clippy before applying it. If any Rust test fails, do not bypass the CI gate; provide the failing job log for targeted correction. Do not deploy mainnet funds on this devnet-only artifact.
