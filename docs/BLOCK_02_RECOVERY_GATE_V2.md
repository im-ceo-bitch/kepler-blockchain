# Spider Chain Block 02 — cumulative safety/recovery increment

Status: **RESEARCH CANDIDATE — NOT PRODUCTION READY**. The patch is cumulative over `kepler-blockchain-main 3.zip`, and includes all previous `spider-update.zip` entries. It is designed for the existing `Spider Chain — ZIP Installer` in GitHub Actions. No workflow changes, new dependencies, or modifications to the SHA-256 protected Block 1 files are made.

## Changes in this increment

- A restarted Phase-2 peer recovers the **already reserved** signed timeout for its current `(height, round)` and rebroadcasts it immediately rather than silently waiting for the next local deadline. Recovery never signs a timeout that was not previously reserved.
- The timeout recovery path checks the recorded reservation's file type, symlink status, and bounded size before delegating to the existing canonical signed-record verifier. Damaged or replaced journal entries fail closed.
- `Phase2SafeSigner::open` now scans historic vote reservation names, owner identity, record sizes, file types and canonical vote-domain prefixes before restoring signing authority. A symlinked or malformed prior reservation prevents reopening. The identity file existing-record path also rejects symlinks.
- New native Rust regressions cover restart/retransmission, corrupt and symlinked timeouts, old-vote damage and symlink rejection. The previous signed round-change and evidence-journal tests remain included.

## Existing research behavior retained

- Signed timeout >2/3 quorums and authenticated round-change certificate persistence.
- Crash replay of prevotes/precommits and safety locks, plus fail-closed finality evidence replay.
- Multi-height **localhost** four-process test fixture with public fixed keys, bounded rounds and deterministic single candidate per height.
- Honest quorum under one offline validator in supported fixed-candidate scenarios.

## GitHub Actions release gate

The pre-installed ZIP Installer builds a **staged** candidate and runs:

```text
cargo fmt --all
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

The new Rust tests are part of `cargo test --all-targets`. The installer must only commit a candidate after those checks pass. In the authorship environment, no `cargo`/`rustc` was available: local Python/model tests and ZIP checks cannot substitute for this evidence.

## Block 02 is NOT closed by this change

Full BFT requires a canonical node state machine carrying competing proposals, signed valid-round information, persistent locking/unlocking with proof transfer, independent analysis of cross-round conflicting commits, real validator key custody, adversarial fault-injection across hosts, and external security review. The current Phase-2 peer explicitly rejects a competing candidate rather than safely resolving arbitrary valid candidate branches. The live node and P2P path must not be treated as finalized by this research journal. **Do not put real SPD, funds, or stablecoin assets on this code.**
