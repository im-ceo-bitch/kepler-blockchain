# Spider Chain Block 3 — Stage 1: certified-only local sync

## Scope and release status

This is an **initial Block 3 research increment**, not a public network or
production-safe chain. It does not change the existing Block 1 engine or claim
security of the complete consensus protocol.

### Included

- New `spider_chain::certified_sync` module implemented in
  `src/block3/certified_sync.rs`.
- New CLI `spider-certified-peer serve|sync` (separate from legacy `peer-sync`).
- A strict version/chain/genesis/validator-set handshake.
- Loopback-only TCP; no internet-facing socket or remote identity claim.
- Length-prefixed, bounded JSON frames, 5-second I/O timeouts, up to 32 evidence
  bundles imported per call.
- Read-only evidence service. No remote transaction submission or bare-block
  finalization.
- Every incoming proof is independently validated by `FinalityJournal::append`:
  proposer signature, prevote/precommit quorums, height/round, state execution.
- Common-height hash check detects divergent certified histories and refuses
  rollback/fork choice.
- Unit tests for two-height replay, idempotency, validator-set mismatch,
  conflicting histories and forged precommit signatures.

### Example

In terminal A:

```sh
cargo run --bin spider-certified-peer -- serve \
  ./node-a-certified ./genesis.json ./validators.json 8843
```

In terminal B:

```sh
cargo run --bin spider-certified-peer -- sync \
  ./node-b-certified ./genesis.json ./validators.json 8843
```

Both journals must use the same genesis and static validator set. The source
journal must already contain certificate-backed records from the validator
research process. Syncing an empty source returns height 0; it does **not**
create coins or fabricate finalized blocks. For more than 32 records, rerun
`sync` until caught up.

### Acceptance commands

```sh
python3 tools/block1_release_gate.py
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
cargo test --lib certified_sync -- --nocapture
```

## Explicit remaining Block 3 tasks

1. Authenticated connections between independent hosts (encrypted transport,
   peer key identity, replay protection and network access policy).
2. Peer discovery, dial scheduling, reconnect/backoff, penalties and resource
   accounting for abusive clients.
3. Integrated validator+sync daemon with consensus messages, verified catch-up,
   reconfiguration boundaries, durable snapshots and fault-injection tests.
4. Read-only **certified-state** RPC and transaction submission routed to the
   consensus mempool, with wallet connection and transaction receipts.
5. Multi-host Testnet acceptance and independent security review. No real SPD or
   USDT until those gates and further audit/regulatory prerequisites are met.

**Threat-model note:** checking `validator_set_hash` ensures protocol
compatibility, not cryptographic authentication of the network peer. A malicious
server can stall, lie about its height or withhold proofs; it cannot make an
invalid proof pass `FinalityJournal::append` unless that verifier or the
underlying BFT security assumptions are broken. Localhost restriction is a
research containment policy, not a remote security solution.
