# SpiderBFT Phase-2, v0.5.2 (research-only)

## What is implemented

The new `src/bft_phase2.rs` module introduces a **separately domain-separated** vote wire object (`SPIDER/BFT/PHASE2/VOTE/V1\0`) with explicit `Nil` and `Block(sha256)` targets and `Prevote`/`Precommit` steps. It has:

- Ed25519 signature verification and canonical lowercase-hex checks.
- Static weighted validator-set verification, duplicate-voter rejection, and **strictly greater than two-thirds** quorum threshold.
- A precommit-signing API that refuses to sign until supplied an authenticated matching prevote QC, plus a crash-conservative local signing journal keyed by validator-set hash, signer, height, round and step, written and fsynced **before** a signature is created. A malformed/incomplete entry fails closed; stale journal deletion and malicious filesystem modifications are not prevented.
- A non-committing round rule engine. Prevotes alone do not lock a candidate. Verified *non-NIL prevote quorum* records a research lock. Conflicting future candidates require an authenticated prevote QC from a round **strictly later** than the lock and **strictly earlier** than the active round. Timeout QCs authenticate round advancement but **never** by themselves authorize conflicting unlocks.
- Distinct Rust integration tests and an independent Python bounded-model gate.

## Critical non-goals

This module is **not connected to existing Spider RPC, the ledger commit path, legacy VoteGuard, proposer signing, the live TCP P2P service, or any monetary finalization**. It is intentionally separate: the old per-height lock cannot safely be swapped out without an entire valid-round proposal protocol, a durable pacemaker and independently audited safety/liveness rules.

A `Phase2Quorum` is not an on-chain finality certificate. No property in this design allows funds to be treated as settled. The model assumptions include static membership and well-behaved honest signers. A real BFT protocol requires proving safety over arbitrary asynchronous delays and Byzantine schedules under precise voting-power assumptions.

## Remaining protocol obligations before replacing v1 locks

1. **Proposal proof binding:** sign and validate `valid_round` together with the candidate block, and independently execute the proposed block against the local ledger before prevoting.
2. **Authenticated precommit rules:** a signer must not sign `Precommit(Block)` without the correct matching prevote QC in the active round, and locks must obey a formally specified unlocking rule. A NIL precommit needs its own exact timeout/availability rules.
3. **Persist full state:** lock round, locked candidate, validated candidate, height, round, and pacemaker state before any outward vote. Multiple storage copies, stale checkpoints, fsync behavior, power failure and rollback must be tested.
4. **Signed view changes:** prove which evidence is carried to the new leader, how earlier precommit QCs are handled, and how to avoid two finalized blocks across rounds.
5. **Independent validators:** wire authenticated messages over the actual network with replay protection, rate limiting and bounded memories. Test process isolation, restart and network partitions in independent hosts.
6. **External analysis:** formal verification/model checking, third-party review of consensus and wallet key custody, economic stake distribution and threat model.

## Why the old rule is not removed

The old `VoteGuard` writes a per-height lock on the first prevote. After a 2-vs-2 split, a future 3-of-4 quorum is impossible even if all honest nodes recover. Simply removing that lock would improve apparent progress but may introduce cross-round safety vulnerabilities. Phase-2 stays opt-in research until the stronger requirements above are met.

## Tests

Local Python design gate: `python3 tools/bft_phase2_model_v052.py`.

GitHub Installer must successfully execute `cargo fmt --all`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets -- -D warnings` **before** merge. Even passing these is not formal security certification.
