# SpiderBFT v0.4.1 — deterministic research rounds

**NO real-money security or distributed finality.** This is deliberately not a complete BFT consensus protocol.

## What this release adds

- Signed, chain/genesis/validator-set/height/round-bound Ed25519 `SignedTimeout` messages.
- `TimeoutCertificate` validates unique signers with **strict >2/3 voting power**, rejecting corruption, duplicates, wrong network, wrong round and unknown signers.
- `VoteGuard::timeout` persists canonical timeout bytes before signing. Existing per-height signing locks still forbid conflicting candidate hashes even after round change.
- Sorted-validator deterministic proposer rotation by height and round, for research only.
- In-memory `simulate_round` with explicit offline validators and dropped prevote, precommit and timeout messages.
- Requires a valid timeout certificate from the immediately prior round to advance to another round.
- Testing with four distinct validator signing keys: all online, one down, two down, missing proposer, lost votes, persistent locks, tampered/duplicate certificates and corrupted timeout records.

## Why this is not yet live consensus

1. Simulator actors share a *single* ledger state. A real network has independent state machines and adversarially scheduled message delivery.
2. A candidate is passed as a local argument, not verified as an authenticated proposal from the scheduled proposer. No network vote messages are exchanged.
3. Timeout certificates justify a round transition **only within this bounded simulator**. They do not implement complete safe unlock rules and may stall indefinitely if nodes signed different candidate hashes.
4. No nil votes, proposer lock/valid round, full prevote/precommit pacemaker, evidence for Byzantine equivocation, stake or dynamic validator rotation.
5. `CandidateCertified` is *not* a committed block: this module never calls storage commit or reports real finality. Existing local P2P block sync remains unfinalized.
6. Timeout signing files do not constitute a robust production-grade consensus WAL and should not protect high-value validator keys.

## How to validate

```sh
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets
cargo test --test bft_rounds_v041
```

## Next

Independent validator processes, authenticated proposal and vote transport over loopback, real round state machines, fork-safety checking and crash-safe consensus state. The final design needs security review and formal verification before real-money use.
