# SpiderBFT v0.4.2 — authenticated loopback transport (research)

**Not live consensus, not a public network, not finality.**

## New functionality

- `src/bft_wire.rs` implements a bounded, length-prefixed JSON-over-TCP wire protocol using only loopback sockets.
- Network handshake binds protocol version, chain ID, genesis hash, full validator set hash, height and round.
- Transport carries **individually signed** `SignedVote` and `SignedTimeout` messages from v0.4/v0.4.1. Every receiver independently validates Ed25519 signatures, the configured static validator set, round/height, vote types and duplicates.
- An independent receiver can reconstruct >2/3 signed prevote/precommit or timeout certificates. No private signing keys are sent or stored by the receiver.
- Receiver enforces 16 KiB frame size, 3-second read/write timeouts, bounded per-round in-memory capacity and limited test sessions. The sender and listener refuse non-loopback addresses.
- `tests/bft_wire_v042.rs` opens **four independent TCP listeners**, transmits real signed research votes and verifies each receiver reconstructs the same 3-of-4 prevote quorum. Separate tests cover invalid signatures, wrong network, duplicates and timeout certificates.

## Safety boundaries and missing functionality

1. A valid certificate **alone is not a finalized block**. Existing `LocalNode::produce_block` still creates unfinalized local research blocks.
2. No validator scheduler, signed block proposals, precommit lock/unlock transitions across rounds, evidence/slashing or consensus state machine.
3. The wire protocol does **not authenticate TCP peer identity**, only Ed25519 signatures of the embedded BFT message. There is no TLS, network encryption or defense for an internet-facing server.
4. Incoming votes are **not persistently stored**. Restart loses the inbox; the v0.4 signing guard remains durable for local signatures.
5. The transport does not synchronize a running validator ledger with other machines. This is a low-level precondition for the future live BFT state machine, not the state machine itself.
6. All keys and assets in the tests are explicitly fictional / insecure.

## Verify with GitHub CI

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

Next: signed leader proposals, precommit WAL, nil/lock handling, real pacemaker and adversarial multi-process tests. Only after a formalized safety proof and external audits may consensus ever be considered for public use.

## Manual multi-process demonstration

Open a local terminal and start a receiver (it stops after 3 sessions):

```bash
cargo run --bin spider-node -- bft-receive 7755 3
```

In another terminal execute the following three **test-key** sends (in order):

```bash
cargo run --bin spider-node -- bft-send-vote 7755 1 ./research-guard-1
cargo run --bin spider-node -- bft-send-vote 7755 2 ./research-guard-2
cargo run --bin spider-node -- bft-send-vote 7755 3 ./research-guard-3
```

The receiver reports whether it reconstructed a 3-of-4 signed prevote certificate. It does **not** create or finalize a block. All keys are explicitly hardcoded research keys. Test this on a local development machine, never with real wallets.
