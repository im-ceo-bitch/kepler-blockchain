# Spider Chain — Block 2 durability and late-finality hardening (2026-11-02)

## Scope and source of truth

This is a **cumulative small patch** against the user-supplied
`kepler-blockchain-main.zip` (archive state dated 2026-10-31), not an assertion
about a newer GitHub commit. It modifies only the Block 2 reactor, its Rust
regression tests, and the corresponding Block 1 manifest's declared evolving
Block 2 test boundary. It does not install either embedded Block 3 update ZIP.

## Changes

1. **Late previous-round proposal intake.** When a validator has already
   entered a higher round using an authenticated timeout certificate, it now
   persists an independently authenticated but previously unseen old proposal.
   It does NOT rewind its round or sign an old ballot. Historical prevotes and
   precommits can consequently assemble finality evidence after out-of-order
   delivery, including across process restart. A second conflicting proposal
   for the same height/round is still rejected.
2. **Durability-error stop condition.** If the reactor snapshot cannot be
   durably committed, its in-process instance becomes permanently poisoned.
   `receive`, `timeout`, `tick`, and `submit` refuse to advance. On ambiguous
   writes to the certified journal, this is also a stop-and-replay condition.
   Protocol-invalid remote commits *without a journal side effect* do not
   poison the reactor (avoids a trivial remote shutdown vector).
3. **Replay validation.** Reopened snapshots must match the next certified
   ledger height, and cannot contain two authenticated votes for the same
   `(round, step, signer)` or duplicate signed timeouts for the same
   `(round, signer)`. Signature verification and active-height checks remain.
4. **Rust integration tests.** Added late old-round delivery + QC finality
   after restart, replay refusal on duplicate signed vote/timeout, and
   durability-barrier failure + restart. The new test source is declared
   Block 2-owned in `tools/block1_release_gate.py`; the one intentional
   changed baseline script SHA-256 is updated in
   `docs/BLOCK_01_SHA256.txt`. No original frozen Block 1 primitives change.

## Local verifications actually performed

- Python Block 1 release/checksum gate: **PASS (51 retained reviewed files)**.
- Python Block 1 independent golden-vector gate: **PASS**.
- Python weighted quorum-model gate: **PASS**.
- Python Phase 2 bounded model gate: **PASS**.
- Python reactor two-value bounded state model: **PASS**.
- Rust build, rustfmt, Clippy, Rust unit/integration tests: **NOT EXECUTED
  LOCALLY**, because Rust tools are not installed in the execution environment.
  Added Rust tests therefore remain **UNVERIFIED** until GitHub Actions runs.

## Required GitHub Actions acceptance

Upload **only** this patch named `spider-update.zip` to the repository root.
The existing `Spider Chain — ZIP Installer` workflow stages the patch, invokes
`cargo fmt`, `cargo check --all-targets`, `cargo test --all-targets`, and
`cargo clippy --all-targets` before committing the staged tree to `main`.
The new Rust regression tests must pass. After installation, manually invoke
`Spider Chain — Rust checks` for a separate CI gate on the exact installed
commit, because the installation bot's push may not trigger the push workflow.

In addition, independently test 4 validators on separate hosts with crash,
partition/heal, delayed certificates, duplicate and malformed votes, and
network delays. Confirm restart preservation of every signed lock and every
finality record. Do not expose this private loopback test runner publicly.

## Production status: OPEN — NOT MAINNET READY

This patch is a targeted resilience increment, **not** completion or a
security audit of production SpiderBFT. The current certified proof format
still supports at most 32 view changes per height; after that the reactor
fails safe but cannot make forward progress. There is no full asynchronous
Byzantine safety/liveness proof, formal correspondence between model and Rust
code, authenticated multi-host deployment, audited key custody, protection
against hostile disk rollback or duplicated validator keys, multi-host
fault-injected soak test, or independent external audit. These remain
mandatory release gates before processing real value.
