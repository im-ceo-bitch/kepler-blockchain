# SpiderBFT phase-complete research milestone (v0.5.0)

This is a **research protocol runner**, not a complete consensus implementation or a finality gadget.
The goal is to exercise cryptographic authorization across separate OS processes and to make
safety-critical dependencies explicit before adding autonomous scheduling.

## Sequence under test

1. Deterministic round-0 proposer constructs a candidate block from an unchanged Devnet ledger.
2. Proposer signs the proposal with a durable per-height signing guard.
3. Four separate receiver processes independently validate the same signed proposal.
4. Three distinct validators sign prevotes (Ed25519); each receiver collects them.
5. The driver constructs a `Certificate { votes: [...] }` containing actual signed prevotes.
6. Every `bft-send-precommit` invocation verifies the certificate (strictly >2/3 weighted voting
   power, correct step, chain, validator set, height, round, candidate and distinct signatures)
   **before** signing its precommit. The signing guard retains the already voted block hash.
7. Each receiver accepts 3 precommits only after locally collecting 3 prevotes. Its persisted
   research phase becomes `CandidateCertified`. No ledger mutation or block finality occurs.

## Independent process and failure cases

- Four journal-backed receiving processes (not four simulated objects in one process).
- Signer CLI calls run in separate OS processes and reuse their individual durable guard paths.
- Full round completion across each receiver; independently verified signed prevote QC.
- A receiver restarts after the prevote QC and recovers the phase before precommits arrive.
- Completed journal replay remains closed and rejects any new proposal.
- A 2-of-4 prevote certificate fails before signing a precommit.
- A certificate with duplicate validators fails before signing.
- A receiver with only 2 prevotes cannot advance to the precommit stage.
- Corrupted signed evidence in a journal causes fail-closed recovery.

## What remains before production consensus

1. An actual per-validator pacemaker and authenticated, remote validator-to-validator transports
   (not centralized scripted coordination, not loopback-only TCP).
2. Formally specified and reviewed Byzantine lock/unlock rules covering **all rounds and heights**,
   including delayed messages, nil votes, timeout/view-change evidence and crashed proposers.
3. Durable atomic block/state commit with independently verified consensus certificate and
   validator-set transitions. The current `CandidateCertified` research phase MUST NOT be used
   to finalize or transfer real funds.
4. Independently controlled private validator keys; no deterministic publicly known keys.
5. State sync, peer membership protection, DoS limits, fuzzing and adversarial network testing.
6. Independent cryptographic, consensus and economic security audits.

## Commands

```
python3 tools/bft_full_round_process.py ./target/debug/spider-node
cargo test --all-targets
```

The GitHub ZIP installer will run the Cargo suite **before** installing the staged update.
If it fails, no code should be promoted to the main branch by that installer.
