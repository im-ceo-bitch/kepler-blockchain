# Spider Chain v0.4.3 — larger cumulative research update

**Status: UNVERIFIED Rust build until GitHub Actions runs. Not a functioning public blockchain.**

Compared with v0.4.2, this cumulative update adds:

1. `bft_proposal.rs` — signed, leader-authenticated block proposals with durable pre-signing per-height locks and independent ledger transition checks.
2. `bft_session.rs` — explicit single-height research state machine that gates prevotes and precommits, rejects non-proposer candidates and processes timeout quorums without committing blocks.
3. `bft_session.rs` — bounded length-prefixed receive journal, fsync on accepted records, strict replay and fail-closed corruption handling.
4. `bft_wire.rs` — signed proposal message type and localhost TCP receiver backed by a research session journal.
5. `main.rs` — optional CLI commands to launch a research receiver and send an authenticated test proposal.
6. `tests/bft_session_v043.rs` — research tests: correct leader, signature tampering, block mutation, premature precommits, insufficient/weighted quorum, timeouts, wrong chain, restart and torn journal, plus four independent TCP receivers.
7. Updated docs and in-code warnings. No workflow additions or modifications.

**Known boundaries:** The simulator does not implement a proven BFT consensus; no cross-round view-change safety, no independent leader pacemaker, no production key management, no public RPC, no finalized block commits. Real SPD or USDT must NOT be used.

## GitHub validation

The existing permanent `spider-upgrade.yml` should stage and run `cargo fmt`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets` prior to committing the update and deleting the ZIP. A failed stage must leave the main source intact.

The archive must be uploaded as **`spider-update.zip`** to the root of `kepler-blockchain`; do not create a new workflow. When installation finishes, verify that `src/bft_proposal.rs`, `src/bft_session.rs`, and `tests/bft_session_v043.rs` appear in the repository. See `docs/BFT_RESEARCH_V043.md` for manual commands.
