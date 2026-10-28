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

- [ ] Persistent transactional database, crash recovery, genesis signing, snapshot/replay.
- [ ] Wire encoding with bounded lengths, authenticated peer handshake.
- [ ] P2P discovery and block/transaction gossip, DoS defense.
- [ ] RPC, light-client proofs, canonical Merkle state structure.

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
