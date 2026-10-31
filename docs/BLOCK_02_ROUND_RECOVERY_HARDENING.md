# Spider Chain — Block 02 round-change recovery hardening

Scope: fixed-candidate, four-validator LOCALHOST RESEARCH SpiderBFT, with public
fixture signing keys. **This is not mainnet consensus, audited finality, a
production Testnet, or an endorsement to process funds.**

## What this cumulative patch now implements

1. Four independent Rust processes accept signed proposals and signed weighted
   prevote/precommit quorums (>2/3), replaying verified finalized evidence.
2. An offline proposer can be replaced on signed timeout quorum without
   using timeouts to unlock a conflicting durable precommit block lock.
3. Timeout QCs are now saved in a separate, single-owner, append-only,
   fsynced journal *before* the local round is advanced.
4. Restart authenticates every journaled QC against the chain/genesis/set
   and reconstructs exactly the contiguous certified round history for the
   current block height. Missing, future, corrupted, symlinked, wrong-set,
   noncontiguous or underpowered records fail closed.
5. The certified journal separately authenticates the entire chain of
   timeout QCs, both voting quorums and block execution before append/catchup.
   Unauthenticated P2P block production remains disabled.
6. New native Rust regressions cover authenticated round-1 certification
   **after a simulated process restart**, malformed certificates, signing
   journal ownership, noncontiguous history, and symlink rejection.

## Release gates: do not mark complete before the green CI

The root `spider-update.zip` is consumed by the existing
`Spider Chain — ZIP Installer` workflow. It stages, formats, compiles, tests,
clippy-checks, then installs only a successful candidate. Its absence of a
Rust compiler in the patch-authoring environment means native compilation
HAS NOT BEEN CONFIRMED. After the installer finishes, run
`Spider Chain — Rust checks` on the exact resulting commit, verify native
multi-process test logs, and check that all tests complete without flakiness.

Suggested manual commands on a Rust host:

```
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets --verbose
cargo clippy --all-targets -- -D warnings
python3 research/block23_completion_audit.py
```

The last audit intentionally returns `NOT_COMPLETE` for research-to-production
blocks. Its `--require-complete` flag MUST fail while outstanding architecture
and independent security gates are not met. A green Rust CI is a prerequisite,
not a proof of Byzantine safety.

## Why Block 02 is NOT production-complete

- The native peer only processes ONE fixed candidate block at each height. It
  cannot reach an arbitrary conflicting-value resolution with valid-round
  proof transfer from a different leader.
- The research peer, unlike `spider-node`, uses public hard-coded keys and
  localhost transport. It is not a deployable multi-host validator network.
- Production requires a complete crash-replayable per-step/per-round state
  machine, persistent message/evidence integrity, key custody, adversarial
  partition testing, formal model safety analysis and external audit.
- Block 03 live P2P and public-node state sync are separate milestones. The
  independent research peer must never be represented as a public network.

Those are *open* gates; this patch does not silently declare them satisfied.
