# Spider Chain v0.4 — OFFLINE consensus research release

## What is new

- `src/consensus.rs`: static 1–128-validator consensus committee, independent of any external blockchain engine.
- Domain-separated and chain/genesis/committee-bound Ed25519 prevote and precommit signatures.
- Signature-validated weighted quorum certificates: strict > 2/3, duplicates excluded.
- Crash-persistent per-height block-hash signing lock: fail closed on conflicting/corrupt vote records.
- Verified prevote QC required before any signer creates a precommit via the guard.
- Read-only candidate block+precommit certificate validation against the existing ledger.
- `tests/consensus_v04.rs`: positive quorum, two-thirds boundary, voting power, replay/tampering, bad committee, missing QC and crash recovery.

## NOT yet included

- Vote gossip in P2P, round changes, locking/unlocking beyond single-candidate-per-height, leader election, finality-gated durable storage, staked validators, fork choice or liveness.
- Audits, public RPC/network, custody or transfer of real money, real USDT or value-bearing SPD.

## Deployment

- Upload only the archive `spider-update.zip` to the repository root. The permanent `.github/workflows/spider-upgrade.yml` handles checking and installation.
- This ZIP deliberately does **not** contain any `.github/workflows/` files, so it cannot modify your permanent GitHub installer or CI.
- Before upload, remove any leftover `spider-update.zip` from a previously failed attempt, or replace it through an ordinary commit.
- Watch `Spider Chain — ZIP Installer / verify-and-install`. If green, verify `src/consensus.rs` and `tests/consensus_v04.rs` exist in `main` and the ZIP is gone.

## Review gate

The build/test result from GitHub Actions is a required basic quality check, but cannot establish security or a functional BFT network. Do not make financial-security claims from these test cases.
