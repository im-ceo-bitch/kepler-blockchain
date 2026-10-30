# Spider Chain — Blocks 02 and 03: verified integration boundary

**Status: NOT CLOSED.** This is an engineering increment, not a production consensus release.

## What is newly delivered

- `src/bin/spider-bft-evidence.rs` — native Rust program for independent authentication of a signed `SignedProposal`, a weighted `Phase2Quorum` of prevotes and a weighted `Phase2Quorum` of precommits. It validates the proposed block by independently applying it to a scratch ledger. It refuses wrong chain/genesis, bad signatures, duplicated/insufficient voters, wrong round or inconsistent block commitments.
- Read-only TCP verifier bound to `127.0.0.1`. Fixed maximum 512 KiB input frame, two-second read/write timeouts, bounded request count; no disk writes and no state transition of the running chain. A successful response is explicitly `NOT_FINAL`.
- Seven Rust tests in the new standalone binary: valid quorum, insufficient quorums, signature/genesis corruption, wrong round/block, successful loopback framed message and oversized frame denial.
- `research/block23_completion_audit.py` — reproducible independent models and explicit **fail-closed** acceptance inventory. `--require-complete` intentionally returns exit code 2 while core distributed safety gates remain unresolved.

## Local check commands (when Rust is available)

```sh
python3 research/block23_completion_audit.py --json block23-status.json
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
```

Existing GitHub Installer runs formatting, Cargo checks/tests and Clippy (without `-D warnings`). It does not prove correctness of BFT safety. The `--require-complete` gate is for milestone acceptance; do not add it to a regular build until the remaining features are implemented.

## Requirements for closing Block 02 (consensus)

1. One canonical Rust state machine, not two parallel protocols. Independent four-process validators automatically propose, prevote, precommit and advance height after **durable** finality.
2. Protocol rules for prevote NIL, precommit NIL, timeouts, round unlock, proposer selection, persistent locks, quorum certificates, faulty leaders and network partitions.
3. Byzantine safety invariants for non-conflicting commits, recorded as a checked formal model (e.g., TLA+/Apalache or an equivalent independent model), with failure cases and assumptions documented.
4. Crash consistency between vote/signature WAL, certificate, state root and block file. No rollback that permits conflicting signatures.
5. Real four-node run with fault injection and observation of the same state root across multiple heights.
6. Independent security review before funds are allowed.

## Requirements for closing Block 03 (network)

1. Single node runtime owns ledger persistence; validator/RPC/P2P do not race over files.
2. Authenticated and confidential peer transport, replay prevention, allow/block lists, discovery with resource quotas, rate limits, timeouts and bounded memory.
3. Verified block/commit evidence on every sync path, including fresh, restarting, delayed and conflicting peers; no consensus-free local `Submit -> produce_block` path to chain state.
4. Persistent peer state, durable catch-up, snapshot/fast sync rules, full-history verification, restart after power cut and disk corruption.
5. Cross-host 4-node tests on multiple servers, concurrent transactions, partitions, replay attempts, DoS tests and low-disk resilience.
6. Documented key management, secrets rotation, telemetry and operations runbooks.

## Current critical gaps

- `src/p2p.rs` includes an explicitly research-only `Submit` operation that calls `node.produce_block()` without a BFT certificate. **Do not expose it publicly or interpret its blocks as finalized.**
- `src/bin/spider-bft-phase2-peer.rs` uses deterministic public research keys and collects research quorums, but does not commit to the ledger.
- `src/bft_phase2.rs` contains research round rules, not a formally proven multiround consensus or audited key custody system.
- No real USD-stable asset or USDT can be created by renaming a test token.

## Release control

Use one existing `.github/workflows/spider-upgrade.yml`. The patch contains no workflow modifications, no new dependencies, and no changes to the existing monetary core. **Never label Blocks 02/03 DONE merely because Cargo exits 0.**
