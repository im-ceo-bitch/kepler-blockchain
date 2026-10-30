# Spider Chain — Block 02/03 integration safety hardening

Status: **NOT COMPLETE**. This patch closes the dangerous remote `Submit -> produce_block()` path; it does not create finality.

## Changes

- Remote P2P `Submit` now returns an explicit error, and cannot mutate the node ledger or produce a block.
- Existing read-only P2P status and `GetBlock` remain loopback-only. Explicit **local devnet blocks are still unfinalized**, including their sync and RPC representation.
- Rust integration tests now distinguish an explicitly locally produced demo block from a remote transaction. A new regression test asserts rejected remote submissions do not change persisted chain height or balances.
- There is **no** claim of authenticated cross-host transport, liveness under Byzantine faults, or block finality.

## Why Block 02 is still open

1. One canonical (not multiple incompatible) BFT state machine with round-change, valid/locked rounds and NIL voting.
2. Validator-managed proposals/prevotes/precommits over authenticated P2P with durable signing and crash recovery.
3. Verified finality certificate and an atomic commit pathway that binds evidence to state root.
4. Four real Rust validator processes across multiple heights, partitions and restarts.
5. Formal safety evaluation and independent security audit before real assets.

## Why Block 03 is still open

1. One runtime owns ledger and consensus persistency, and independently handles RPC/P2P requests.
2. Cross-host authenticated encrypted peers (not just localhost), replay prevention, limits/DoS and peer selection.
3. Block synchronization must verify *finality evidence*, never only `Ledger::apply_block`.
4. Recovery from disconnect, lag, divergent peers, replay, corrupt disk and cross-server failover.
5. Four-host deployment and chaos tests.

## CI and acceptance

This archive only includes `src/p2p.rs`, `tests/p2p_v03.rs`, and this document. No workflow edits, no new deps.

Existing ZIP Installer must run: `cargo fmt --all`, `cargo check --all-targets`, `cargo test --all-targets`, `cargo clippy --all-targets`. A green build confirms compilation/tests but **does not** complete Block 02/03. Do not use the devnet or this patch for real assets.

**Baseline:** The two intentionally updated Rust files receive new SHA-256 entries in the Block-01 review manifest. This is a reviewed baseline revision, not a bypass of the integrity gate.
