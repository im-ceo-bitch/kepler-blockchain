# Spider Chain — Block 02 / Stage 03: native Phase-2 research processes

**Status:** Candidate pending real Rust CI. Not a full consensus engine, production P2P, or finality implementation.

## Deliverable

New Rust executable `src/bin/spider-bft-phase2-peer.rs`, compiled automatically as a Cargo binary. It starts one loopback-only listener per validator, uses four fixed **public testing** Ed25519 identities, builds the same deterministic candidate ledger snapshot on each process, verifies the signed proposer block, and independently makes `prevote` and `precommit` decisions. A precommit requires a verified strict `>2/3` prevote QC. Every process gathers independently verified `>2/3` precommit votes and reports `CERTIFIED_LEDGER_COMMIT` after writing a bounded evidence+block record
through `FinalityJournal`. This is one localhost research height only, not
production finality.

- Native Phase-2 wire packets are length bounded and use signed `Phase2Vote` and `SignedProposal` messages, not the older `SignedVote` V1 network protocol.
- `Phase2VoteGuard` writes each signing reservation to disk before signatures are disseminated. Replaying a matching vote is idempotent; conflicting votes are rejected.
- TCP is **only** bound to `127.0.0.1`. Each receiver checks proposal provenance and executes the candidate independently against its own ledger copy.
- The peer process has an approximately 12-second bounded round and continues retransmitting briefly after observing a certificate so slower peers can finish.
- All four OS processes independently manage their own listeners. No Python process sends instructions for specific consensus phases.

## Verified behavior and limitations

Native Rust unit tests (`cargo test --all-targets`) cover signed quorum, lack of quorum, altered signatures, duplicate delivery and the frame-size boundary. **These are implemented but have not been executed in this environment.** This patch does not change existing monetary or ledger core files.

An additional stdlib-only Python harness starts four *actual Rust executable processes*, independently checks their exit statuses, then verifies that two participants cannot form a certificate. Unlike the earlier Python simulation, it uses the real Rust Phase-2 signature and candidate validation format. This harness is opt-in and **does not run automatically in existing GitHub Actions**.

After a green Installer, run these commands in a Rust-enabled environment:

```bash
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
cargo build --bin spider-bft-phase2-peer
python3 research/phase2_native_process_test.py target/debug/spider-bft-phase2-peer
```

The harness is designed to run 4/4 and 2/4 cases. It must be tested against the real binary before counting the multi-process acceptance criterion as passed.

## Not delivered yet

- Multi-round pacemaker, real NIL timeouts, cross-round lock and unlock proof, leader failure recovery, Byzantine partitions, durable receiving WAL and peer discovery.
- Autonomous ledger commitment, shared committed state roots or Byzantine finality.
- Production validator keys, production network security, live SPD or USDT.

**Never interpret `CERTIFIED_LEDGER_COMMIT` as production-finalized funds.** The current Spider Chain still requires formal consensus specification, adversarial distributed tests and independent security audits.
