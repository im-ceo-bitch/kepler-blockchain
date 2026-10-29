# Implementation Checklist

## Stage 1: Transfer engine — included (needs Rust CI verification)

- [x] Repo structure, Cargo manifest, CI workflow.
- [x] Signed transactions, native SPD + test-only token ledger.
- [x] Canonical hashing, Bech32m addresses, nonce/expiry/replay controls.
- [x] Atomic fee debit separately in SPD and amount-preserving test asset transfer.
- [x] Locally generated and verified blocks, transaction root, state digest.
- [x] Automated tests written.
- [ ] Run Rust compiler and test suite on GitHub Actions (environment used to prepare this ZIP has no Cargo/Rust toolchain).

## Stage 2: Real node engineering

- [x] Initial single-node durable block files, fixed-genesis validation and replay (v0.2, not production transactional DB).
- [ ] Harden persistent store for mainnet: transactional database, snapshots, crash/fault injection, genesis governance.
- [ ] Wire encoding with bounded lengths, authenticated peer handshake.
- [ ] P2P discovery and block/transaction gossip, DoS defense.
- [x] Local loopback-only research JSON RPC (v0.2).
- [ ] Authenticated remote RPC, light-client proofs, canonical Merkle state structure.

## Stage 3: Consensus and economic safeguards

- [ ] SpiderBFT spec with quorum intersection and lock/view-change proofs.
- [ ] Weighted PoS, validator change delay, slashing protection and independent nodes.
- [ ] Governance and fee model with robust anti-spam protection.
- [ ] Mainnet distribution, audited supply schedule, 20-year stress simulations.

## Stage 4: Spider VM

- [ ] Deterministic bytecode and versioning.
- [ ] Bounded gas/memory, storage, nested calls, reentrancy protection.
- [ ] Contract deployment / invocation and sandboxing.
- [ ] Reviewable token factory and asset metadata governance.

## Stage 5: Integration and public testnet

- [ ] Spider Wallet integration with secure key custody and hardware key options.
- [ ] External BTC/ETH/SOL wallet engines independent from Spider Chain.
- [ ] Legitimate issuer integration for real USDT when authorized and feasible.
- [ ] Adversarial/fuzz/network testing; independent audit and regulatory review.


## v0.3 P2P research transport (October 2026)

Localhost-only framed TCP messaging, genesis/version handshake, bounded block requests, local block replication and one-hop signed transaction relay. No BFT or finality. For practical examples see [P2P_V03.md](P2P_V03.md).

Next: integrate a consensus state machine with peer/validator identity, signed votes, fork safety, WAL, independent adversarial tests and formal specification. No public network before review.


## v0.4 checkpoint (offline SpiderBFT research kernel)

New vote and certificate format with weighted >2/3 validation and durable per-height signing guard. Not a complete consensus algorithm. Follow-up requires model checking, nil votes, round changes, proposer selection, peer vote gossip and consensus-gated durable storage.

- SpiderBFT v0.4.1 research: signed timeout quorums and in-process four-validator round simulation (not network consensus).


## v0.4.3 research checkpoint

Research protocol: authenticated leader proposals, independent candidate validation, phase-gated prevote/precommit collection, local durable message journals, TCP recovery tests. Not a real validator consensus state machine, not transaction finality, not Mainnet. Next: model-checked cross-round lock/unlock invariants and safe multi-process pacemaker.


## v0.4.4 security research milestone
Conservative persistent round transitions, quorum-derived sticky candidate evidence, exclusive research journal lease, fail-closed recovery. **Not a complete BFT or live finality engine.** See `V044_RELEASE_NOTES.md`.
