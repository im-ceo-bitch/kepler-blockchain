# Spider Chain — Testnet engineering acceptance and release boundary (2026-11-24)

## Decision

**LOCAL OPERATIONS CANDIDATE — NO PUBLIC TESTNET CLAIM.** The existing v0.5.2 Rust BFT implementation and signing rules remain unchanged. This patch adds an operable single-host four-process testnet, transaction signing and a fail-closed end-to-end acceptance harness. No network-wide consensus proof, independent audit, Rust compile or native-process execution has been performed in the authoring environment. Do not label this as production-ready.

## Changes and safety invariants

| Domain | Increment | Release gate |
|---|---|---|
| Genesis | Randomized test-only account and validator identities, independent Rust-compatible genesis hash, immutable local config | `testnet/tests/test_local_testnet.py`, Rust startup |
| Signers | Four distinct Ed25519 seeds; configs and seeds mode 0600; no overwrite; reject symlinks or duplicate keys | Local Python unit suite |
| Validator runtime | Four existing `spider-validator` processes; separate data directories and localhost gossip/ingress/reads | Native compiled acceptance only |
| Duplicate launch | POSIX `flock` guards launcher state; avoid concurrent use of journals | Operator process control, unit tests |
| Authenticated adapter | Existing bearer-token Wallet Gateway bound to loopback, optional supervisor-managed startup | Existing 15 gateway tests, native E2E |
| Signed transfers | Canonical Rust-compatible transfer bytes, Ed25519 validation, atomic SPD integers | Python vector tests + native 4-receipt E2E |
| Certified state | All four RPCs must agree on block hash, state root and predecessor at highest common height | `chain_state()`, 4-process E2E |
| Restart | All nodes stop together, reopen persisted stores, verify identical certified tx and include a second distinct tx | `testnet/acceptance.py` (must execute) |
| CI baseline | Repaired stale Block 1 *manifest entry* for unchanged `tools/block1_release_gate.py` (actual SHA-256 665f7b4...) | `python3 tools/block1_release_gate.py` |

**Important provenance:** Prior archive's `docs/BLOCK_01_SHA256.txt` expected an obsolete hash for `tools/block1_release_gate.py`, despite `docs/RELEASE_GATE_20261104.md` describing the correct hash. The existing script itself is not modified. This change corrects one manifest entry only; it is not a cryptographic release signature and does not certify the code. New tooling lives under `testnet/` to avoid silently expanding the frozen Block 1 manifest.

## Executed checks in current environment

- Python `unittest` 16 new local testnet / acceptance control tests: PASS.
- Python 15 gateway/mTLS/replay regression tests: PASS.
- Python 6 research release oracle tests: PASS.
- Block 1 SHA256 baseline gate (51 files): PASS after documented digest correction.
- Bounded quorum and phase-2 and reactor model scripts: PASS; **not formal unbounded consensus proofs**.
- Python bytecode compilation for added tooling: PASS.
- **Rust `cargo build`, `cargo check`, `cargo test`, `cargo clippy`: NOT EXECUTED** (Rust toolchain missing; cannot fetch it in environment).
- **Real four Rust processes, signed live TX, restart and finality: NOT EXECUTED HERE**; `testnet/acceptance.py` is supplied as the actionable gate.

The transfer signing payload currently binds **chain ID only, not genesis hash**; separate networks reusing `spider-devnet-1` must never share funded signing keys or treat signatures as isolated across different genesis. A production network needs a distinct chain ID and explicit chain/genesis replay protection in wallet and Rust transaction verification. The local toolkit creates fresh test-only keys for every new genesis.

## Remaining blockers to claim a public, independent-operator testnet

1. Independent-node WAN transport with reviewed mutual TLS, unique private operators, verified DNS identity, peer authorization/revocation, firewall and DoS/rate protections. Existing TLS relay tests prove encrypted frame forwarding only, not an operable four-host network.
2. Cross-height catch-up for long-disconnected validators, snapshot/checkpoint verification, transaction pool durability, reproducible restore/backup and strict corruption recovery. Current local P2P gossip is insufficient evidence for these properties.
3. Safety/liveness analysis and implementation against arbitrary Byzantine proposals, long partitions, round-change and valid-round races, stalled/offline leaders, delayed votes and misconfigured power. Prove no conflicting finalized roots under the fault bound, not just a happy path.
4. Per-node operator identities, secret/key lifecycle (generation, encrypted backup, rotation, revoked node replacement), process isolation and non-root services; automate multiple server deployment only after security review.
5. Telemetry (height, backlog, last commit, vote/QC rates, storage, peer TLS, consensus timeouts) and on-call alerting; SLOs, incident response, disaster drills and repeatable versioned releases.
6. Independent source and security audit, dependency/lockfile review, reproducible build provenance, targeted fuzzing and adversarial staging, plus separate economic/token/bridge legal and security reviews. **Real SPD/USDT must remain disabled.**

## Operational GO/NO-GO

**GO for supervised single-host developer research** only after `bash testnet/verify.sh` passes with Rust and `testnet/acceptance.py` produces `"pass": true`; the operator separately confirms no public ports and no secrets in Git.

**NO-GO for public network / production payments / mainnet**, regardless of local pass, until the six blockers above are closed with independent evidence.

## ZIP Installer caveat

The existing `.github/workflows/spider-upgrade.yml` rejects `.github/` ZIP members. The additive `spider-update.zip` contains no workflow files, preserves this safeguard and removes no source files. If you want to add or alter GitHub workflows, submit them as a separately reviewed Git commit with suitable GitHub workflow permissions, **not** inside the installer ZIP.

## Optional CI workflow included in FULL archive

`.github/workflows/spider-local-testnet.yml` compiles the Rust code, runs the Python/crypto checks, launches an isolated four-validator testnet and enforces the signed-transaction/restart gate. **The ZIP Installer cannot install workflow files.** Install this separate GitHub workflow through a reviewed Git commit with appropriate workflow permissions; the normal source patch does not activate it automatically. Logs on failure exclude the private `node-data/.../private/` directory.
