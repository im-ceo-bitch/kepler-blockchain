# SpiderBFT v0.4.3 — research proposals, phase transitions and durable message inbox

**DO NOT USE WITH REAL FUNDS.** This update is a non-finalizing consensus research stage and does not transform the local P2P block stream into finalized blocks. No slashing, automatic pacemaker, proper BFT view-change locks, governance, stake accounting or public validator networking is present.

## Deliverables in one cumulative ZIP

- **Signed block proposals:** `src/bft_proposal.rs` binds the proposal to the chain, genesis, validator set, candidate hash, height, round and nominated proposer. Before signing, the local `VoteGuard` persists a conservative per-height block lock.
- **Independent candidate validation:** the receiver independently checks the proposed block's transaction root and deterministic ledger transition. The message's signature alone does *not* prove the block is valid.
- **Explicit phase-gated research sessions:** `src/bft_session.rs` implements `AwaitProposal → CollectPrevotes → CollectPrecommits → CandidateCertified` or `TimedOut`. A precommit message cannot be processed by this session before the receiver sees its own verified >2/3 prevote certificate.
- **Timeout evidence:** 3 of 4 equal-power signed timeouts can close a research round without accepting or committing a block.
- **Durable receiver journal:** signed, validated messages use bounded length-prefixed JSON records with `sync_all()`. On restart, each message is re-verified and replayed through the same state machine. Incomplete/corrupted journal data fails closed. This is a single-writer research file, not a production validator WAL or filesystem lock.
- **TCP integration:** a new `serve_journal_sessions` mode reuses authenticated localhost-only message handshakes from `bft_wire.rs`. Signed proposals now travel over TCP alongside prevotes/precommits/timeouts.
- **Automated negative tests:** forgery, wrong leader, wrong chain, wrong round, mismatched block, insufficient quorum, premature precommit, duplicate proposals, timeout, restart, journal corruption. Four localhost TCP receiver threads independently gather messages and recover their sessions from separate journals.

## Smoke test: proposal plus 3 authentic prevotes

Terminal A:

```bash
cargo run --bin spider-node -- bft-research-serve ./round-01.wal 7756 4
```

Terminal B (separate shell):

```bash
cargo run --bin spider-node -- bft-send-proposal 7756 ./leader-signing-guard
cargo run --bin spider-node -- bft-send-vote 7756 1 ./guard-1
cargo run --bin spider-node -- bft-send-vote 7756 2 ./guard-2
cargo run --bin spider-node -- bft-send-vote 7756 3 ./guard-3
```

Expected receiver phase: `CollectPrecommits` after 1 valid proposal and 3 signed prevotes. Do not delete a validator's signing guard to force a conflicting second signature. These test keys are public and unsafe outside local research.

**Full research sequence** including precommits and verification of all four separately journaled receivers is covered by:

```bash
cargo test --test bft_session_v043
cargo test --all-targets
cargo clippy --all-targets
```

## Outstanding blockers to real consensus

1. No nil prevotes or justified cross-round lock/unlock transition: current per-height `VoteGuard` can permanently prevent progress, and timeout evidence alone is **not sufficient** to justify voting for a conflicting block.
2. No robust asynchronous processing, replay protection for globally retained evidence, authenticated persistent peer identities, reconnection logic or arbitrary network topology.
3. No validator set changes, stake and slashing, durable consensus WAL suitable for multiple processes, secure private keys or cryptographic protocol model checking.
4. No certified block storage: the existing `LocalNode` still produces **unfinalized** blocks. This stage never calls `commit_block` based on a research certificate.
5. A journal can detect corruption, but cannot prevent a malicious operator from truncating/deleting the file. It has no cross-process file lock and no hardware key storage.
6. Although the research record signs a candidate, blocks can exceed the 16-KiB research TCP frame cap; streaming and a bounded complete proposal format are future work.

## Compatibility / deployment

The update is cumulative over Spider v0.4.2, preserves `Cargo.toml`, `src/node.rs`, existing CLI commands, wallet RPC prototype and transfer test vectors. No `.github/workflows` files are included. Upload only `spider-update.zip` through the existing permanent installer.

The code is not a publicly accessible node and must not be used to send live SPD or actual USDT.
