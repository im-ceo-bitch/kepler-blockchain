# SpiderBFT Research v0.4 — static voting and certificate safety kernel

> **OFFLINE RESEARCH ONLY.** This is not a complete Byzantine fault-tolerant consensus algorithm, does not finalize transactions on a live network and is NOT SAFE FOR REAL FUNDS. Signatures in integration tests use publicly known keys.

## Implemented in `src/consensus.rs`

- Deterministic static validator set of 1–128 sorted Ed25519 consensus public keys and positive u64 weights (using u128 to total weight).
- Membership commitment binds `chain_id`, `genesis_hash`, validator public keys and voting weights.
- Domain-separated Ed25519 `Prevote` and `Precommit` messages. Every signature binds chain, genesis, validator-set hash, height, round, step, block hash and signer.
- Strict weighted **greater-than-two-thirds** verified quorum, with duplicate-signature rejection and independently checked signatures.
- Precommit signing requires a valid prevote quorum for the *same* height, round and block hash.
- `VoteGuard` durably records `(network, signer, height, block hash)` **before signing**. Any conflicting block at the same height fails closed across restarts; corrupted lock files also fail closed.
- `verify_candidate` checks the proposed block's full ledger transition and certificate without mutating the current ledger.

## Crucial limitations

1. **No live vote exchange**: the v0.3 P2P transport remains a loopback-only block-transfer research prototype. It does not gossip votes or form live quorum certificates.
2. **No full Tendermint/HotStuff implementation**: proposer rotation, nil votes, prevote locks/unlock justifications, round changes, timeouts, asynchronous message handling and partial-synchrony liveness are absent.
3. **Conservative lock**: once a validator signs *any* candidate hash for a height, it cannot sign a different hash for that height in any later round. This intentionally simplifies some local conflicting-vote cases but can permanently **stall** progress; therefore this is a research safety primitive, not a working consensus protocol.
4. **No finality enforcement in node storage**: existing `LocalNode::produce_block` and `p2p::sync_from` explicitly remain **unfinalized**. They cannot assert BFT finality from these offline certificates.
5. No stake-backed enrollment, validator-set reconfiguration, jail/slashing, evidence storage, snapshot sync or formal verification.
6. Signing guard protects only processes consistently using the guard and an uncompromised private key/storage. It is NOT HSM protection, not a slashing-protection audit, and is vulnerable to malicious operators deleting lock files.
7. File locks here are not secure against malicious filesystem writers and do not authorize production validator signing.

## Next research milestone v0.4.x

- Formal transition system with distinct proposal, prevote, precommit, nil-vote, lock, valid-round and timeout states.
- Deterministic simulations of honest, delayed, equivocal and crash-recovering actors.
- Property/model checking that conflicting blocks cannot both finalize under <1/3 Byzantine voting power.
- Live four-validator localhost test harness with controlled message delivery, separate consensus signing keys and crash recovery.
- Only after sufficient security work should certified blocks gate durable node commits; **the current code must not gate real payments**.

## Running tests

```bash
cargo fmt --all -- --check
cargo test --test consensus_v04
cargo test --all-targets
cargo clippy --all-targets
```

This is a **Spider-owned** prototype, not Cosmos SDK, CometBFT or any imported consensus engine. It still uses standard Ed25519, SHA-256 and serde libraries, as previously agreed.

## v0.4.1 follow-up

See [BFT_ROUNDS_V041.md](BFT_ROUNDS_V041.md) for signed timeouts, strictly weighted timeout certificates and deterministic four-validator round simulation. These additions do **not** grant liveness or block finality.
