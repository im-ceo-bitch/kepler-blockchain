# Block 2 merged update — evidence + native research certified commit

Status: **candidate for Rust CI**, NOT complete autonomous SpiderBFT and NOT mainnet.

The user did not install the previous Finality Gate ZIP. This update carries
that exact work plus a native four-process integration of certified block
storage in the existing localhost Phase-2 peer executable.

### What works after successful Rust CI

1. Each process verifies the leader's signed proposal against its ledger.
2. Each process validates signatures and >2/3 prevotes before precommitting.
3. Each process requires >2/3 precommits for the same block/round/height.
4. `FinalityJournal` executes the block, atomically publishes evidence+block
   in one bounded record and replays and verifies on restart.
5. The native one-height process test checks three things separately:
   success from four processes; actual durable evidence files; and absence
   of such files when only two processes run.

### Exact limitations — blockers to closing Block 2

- Only **one predetermined block at height 1**, and only round 0: no automatic
  timeout-based view change; no multi-height chain under network failures.
- All four keys are **public deterministic test keys**. Network is localhost;
  wire transport has no validator-to-validator channel authentication.
- `SignedProposal::sign` uses the conservative legacy per-height lock;
  a liveness-safe Phase-2 round-change proposer journal is not integrated.
- A local quorum certificate is not an independently verified safety proof
  of all allowed voting histories. Independent protocol security review,
  formal safety/liveness analysis, crash/power-loss and partition tests required.
- Legacy local devnet `LocalNode::produce_block` still exists for explicitly
  local testing; it MUST NOT be advertised as BFT finality.

Do not transfer real SPD/USDT. No production-mainnet deployment.

### CI

The current GitHub ZIP Installer must pass `cargo fmt --all`,
`cargo check --all-targets`, `cargo test --all-targets`, `cargo clippy --all-targets`
before commit. Additionally, run after building `cargo build --bin spider-bft-phase2-peer`:

`python3 research/phase2_native_process_test.py target/debug/spider-bft-phase2-peer`

A green CI compilation alone does NOT close the consensus block.

### CI hardening in this cumulative release

`tests/bft_native_certified_process.rs` runs the real four-process executable
from `cargo test --all-targets`, so the normal existing Installer checks it.
The Block 1 SHA list retains strict hashes for untouched files; the five
explicitly changed source/test paths of Block 2 are no longer compared against
pre-formatting hashes. They are required to exist and are exercised through
Cargo build, native process test and regression tests. No CI workflow changes.

### CI hardening in this cumulative release

`tests/bft_native_certified_process.rs` runs the real four-process executable
from `cargo test --all-targets`, so the normal existing Installer checks it.
The Block 1 SHA list retains strict hashes for untouched files; the five
explicitly changed source/test paths of Block 2 are no longer compared against
pre-formatting hashes. They are required to exist and are exercised through
Cargo build, native process test and regression tests. No CI workflow changes.
