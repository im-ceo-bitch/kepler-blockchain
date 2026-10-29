# Spider Chain v0.4.2 — Networked BFT vote transport

This release is **research only**, and does not finalize any block or handle real funds.

## Additions

- `src/bft_wire.rs`: framed, size-bounded TCP transport bound to loopback.
- Strict handshake checks wire version, chain ID, Genesis, validator-set hash, height and round.
- Incoming signed prevotes, precommits and timeout messages are independently cryptographically verified before in-memory recording. Duplicate messages are idempotent; conflicting signed messages are rejected.
- Certificate reconstruction using the existing strict weighted >2/3 logic.
- CLI experiments: `bft-receive`, `bft-send-vote` with permanently public test keys.
- Tests in `tests/bft_wire_v042.rs`: four independent listeners exchange votes and reconstruct quorums; other tests cover forged, duplicate, wrong-network and timeout messages.

## Safety exclusions

No untrusted public interfaces, no authenticated peer identities beyond embedded Ed25519 signatures, no persistent incoming vote records, no authenticated block proposals, no automatic consensus state machine, no finality, no Spider VM, no real SPD/USDT. This is a step toward those components, not a replacement.

## Install

Upload only `spider-update.zip` to `kepler-blockchain` repository root. Keep the existing `.github/workflows/spider-upgrade.yml` and `rust-ci.yml`. The permanent installer should verify and install the ZIP, then remove the archive upon successful commit.

GitHub must confirm `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets` before this candidate is described as passing CI.
