# Block 2 cumulative reactor delivery — 2026-10-31

## Status

This update integrates the previously unapplied `spider-update.zip` from the
uploaded repository and adds a transport-independent, durable multi-value
reactor. It is a **bounded private-network engineering candidate**, not a
production-ready blockchain or an unbounded asynchronous safety/liveness proof.
The full original request must not be represented as independently audited or
unconditionally complete on the basis of these tests.

## Implemented

- `src/bft_reactor.rs`: independently executed competing proposals, deterministic
  leader rotation, authenticated timeout quorums, NIL ballots, durable signing
  intentions, durable valid-round QC transfer and late prior-round finality.
- Locks are persisted before precommit. A timeout never unlocks a block. A
  conflicting value requires a verified prior-round QC newer than the lock.
- Restart replays the certified ledger and verifies saved messages/QCs. Missing
  state with existing reservations and malformed state fail closed. A crash
  between finality journal commit and state reset is recovered from the journal.
- Candidate reservation precedes proposal signing. Separate proposer journals
  permit different candidates in different rounds; vote locks remain enforced
  by the exclusive Phase2SafeSigner.
- The reactor privately owns CertifiedNode: its ledger commit path accepts only
  fully verified FinalityEvidence. Pending transactions do not change balances.
- `spider-node validator CONFIG.json` and `spider-validator CONFIG.json` run the
  same reactor over bounded length-prefixed TCP. Private loopback only. Genesis,
  membership, per-validator key and storage are supplied in configuration;
  production code does not embed the laboratory keys.
- Retransmission of proposals, votes, timeout QCs, valid-round QCs and recent
  finality certificates allows lagging participants to recover.

## Verification

See `docs/BLOCK_02_VERIFICATION.txt` for exact command results and test totals.
The new Rust integration suite covers:

1. Multiple heights, journal replay and restart.
2. Offline leader and authenticated round change.
3. 2+2 partition: no finality; healing: progress resumes.
4. Different proposed values in successive rounds, with a crash between rounds.
5. Delayed previous-round precommit certificates.
6. Durable valid-round transfer of a locked value to a new leader after restart.
7. Corrupt snapshot rejection.
8. A real signed transfer: consensus, independent execution, persisted evidence
   and replay; recipient balance is verified after finality.
9. Four independent Rust processes: multiple heights, restart, partition/heal,
   and one absent leader. Every process owns a separate signing and ledger store.
10. An exhaustive finite two-value model: four rounds, three honest signers and
    one equivocating signer, hidden QCs, all honest ballots and QC recipient
    subsets. 21,024 transitions; no two conflicting finalizations.

The model is an explicit finite, round-indexed abstraction, NOT a formal proof
of the Rust implementation under arbitrary interleaved asynchronous schedules.
Existing weighted quorum, forged signature, double-vote, stale reservation,
corrupt journal and finality import regression tests remain in the suite.

## Material boundaries / remaining acceptance work

- Static membership; maximum round 32 per height inherited from finality proof
  validation. Exhausting this limit stops progress safely. A complete protocol
  must replace the bounded proof chain with an independently reviewed strategy
  for indefinitely many view changes, rather than silently resetting locks.
- The network harness is four processes on one host, not four independent hosts.
  Public discovery, peer authentication/rate limiting and long-range sync are
  Block 3 work. Recent certificate retransmission is limited to 16 heights.
- No unbounded asynchronous model/proof or external security audit is supplied.
- Host filesystem rollback, duplicated signing keys and hostile local access
  are outside the journal threat model. Mempool persistence is not supplied.
- The old development simulator/RPC remains explicitly unfinalized. It must not
  be treated as a validator endpoint. Use the validator mode and its separate
  certified store for this acceptance scope.
- Proposer signatures bind the block/domain/round; valid-round metadata is
  authenticated through its separately signed QC, not a new proposal wire V2.
- Never deploy this candidate for customer funds or advertise Mainnet readiness.

## Configuration and command

Configuration fields: `genesis`, `validators`, `key_hex` (32-byte private seed),
`directory`, `listen`, `peers`, `target_height`; optional `timeout_ms` (default
4000) and `duration_ms` (default 30000; at most 300000). Protect the config file;
never commit a real private key. `listen` and every peer must be loopback.

```
cargo run --bin spider-node -- validator /private/path/validator.json
```

The runner is intentionally a bounded acceptance daemon: it exits after reaching
its target plus a dissemination grace period, or reports a deadline failure.
An embedding can use Reactor::submit / receive / timeout / tick directly.

## Baseline and installation

The only source of truth used was the supplied archive. This is cumulative:
upload **only** the new `spider-update.zip` to the repository root. Its paths
are compatible with the existing ZIP Installer; no `.github` entries or nested
repository directory are included. The original embedded update is included in
this patch, so there is no need to install it first.

The Block 1 source manifest was reviewed and regenerated for four new files
(reactor, runtime, integration tests, finite model), the main CLI routing, and
two explicit legacy Clippy argument-count annotations. Other original Block 1
source hashes are unchanged. Formatting was applied to previously unapplied
Block 2 files. Existing test fixture defects were fixed with independent signer
journals; no checks were removed or changed to skip on failure.
