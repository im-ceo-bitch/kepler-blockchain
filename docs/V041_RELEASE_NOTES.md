# Spider Chain v0.4.1 release — Round-change research

Research-only incremental release after the v0.4 vote/certificate kernel.

## Additions

- `src/consensus.rs`: signed timeout votes, durable timeout records, weighted timeout quorum certificates.
- `src/bft_rounds.rs`: deterministic proposer rotation and bounded four-validator in-process round simulator with fault injection.
- `tests/bft_rounds_v041.rs`: tested scenarios are encoded as Rust integration tests (run GitHub Actions before considering them passed).
- `docs/BFT_ROUNDS_V041.md`: security model and limitations.
- Version bump and documentation updates.

## Why this is intentionally limited

This release does NOT connect signing validators over the P2P network; it does NOT implement complete BFT safety/liveness, dynamic validator sets, final block commitment or production-grade WAL. Its `CandidateCertified` status must not be interpreted as a production block-finality proof.

Do not connect real assets or real-money wallet functionality. Private keys used for tests must never be used for financial transactions.

## Upgrade

Upload **one** `spider-update.zip` to the root of the private `kepler-blockchain` repo. The existing `.github/workflows/spider-upgrade.yml` is the only installer needed; do not add or replace workflows. A successful installation removes the ZIP from the repository. If the installer fails, inspect its job log; the ZIP remains available for diagnosis and prior code remains unchanged.

Expected GitHub checks: `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo test --all-targets`, `cargo clippy --all-targets`.
