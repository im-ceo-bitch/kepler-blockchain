# Spider Chain v0.4.2 — Independent Layer-1 Research Prototype

**STATUS: DEVNET RESEARCH ONLY — NOT A LIVE BLOCKCHAIN OR REAL-MONEY SYSTEM.**

Spider Chain is being developed independently in Rust without Cosmos SDK, CometBFT, Ethereum or another blockchain engine. It uses well-established cryptographic and system libraries (Ed25519, SHA-256, Bech32m, serde).

Our long-term goal: direct international transfers in which the receiver obtains the full amount of **real USDT** and the sender pays a small, clearly shown **SPD** network fee separately. **Real USDT, USD-indexed fees, BFT finality, guaranteed low fees and mainnet SPD do not exist yet.** `tUSD` is a fictional test-only asset with no backing or monetary value.

## Development status

| Component | Status |
|---|---|
| Canonical account, signed transfers, nonce, SPD fee, test `tUSD` | Local prototype |
| Locally generated blocks and state hashes | Local prototype, unfinalized |
| Persisted blocks and 127.0.0.1-only RPC | Local prototype |
| Local P2P handshake and block sync | Local prototype, unfinalized |
| **v0.4: static validator set, weighted votes, quorum certificates and durable vote guard** | **Offline safety research, NOT live consensus** |
| **v0.4.1 research: signed timeout quorums, deterministic proposer rotation, fault-injected four-validator rounds** | **In-process simulation; NOT live P2P consensus** |
| **v0.4.2 research: TCP transport for individually signed BFT votes/timeouts** | **Loopback sockets with independent signature verification; NOT distributed finality** |
| Real validator P2P voting, proposer authentication, full locks/unlocks and liveness | Not implemented |
| Spider VM, token factory, staking/slashing and tokenomics | Not implemented |
| Public network, audits, real SPD and USDT | Not implemented |

## Quick verification (Rust stable)

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
cargo run --bin spider-node -- demo
# Optional local two-process BFT wire research: see docs/BFT_WIRE_V042.md
```

Read [SpiderBFT research specification](docs/SPIDERBFT.md), [P2P v0.3](docs/P2P_V03.md), [RPC v0.2](docs/RPC_V02.md), [wallet compatibility](docs/WALLET_COMPATIBILITY.md) and [threat model](docs/THREAT_MODEL.md).

**Do not use this repository with actual cryptocurrency, private real-world keys, or exposed public RPC/P2P.** Test key material is publicly known. No security audit has been performed.

## Repository update process

Upload the cumulative patch named `spider-update.zip` to the root of the `kepler-blockchain` repo. The existing `.github/workflows/spider-upgrade.yml` installer validates and tests it before committing source changes and removing the ZIP. **Keep the existing YAML files; do not create a new installer for each release.** If a prior ZIP is still tracked, replace/delete that failed-upload ZIP before installing the new one.

Read [v0.4.2 authenticated transport notes](docs/BFT_WIRE_V042.md) and [v0.4.1 research notes](docs/BFT_ROUNDS_V041.md) for the timeout/view-change simulator and strict limitations.

## Next milestones

1. v0.4.x: signed proposals, durable consensus WAL, nil-vote/locking rules, round-change correctness and model checks.
2. v0.5+: a complete replicated BFT state machine and verified certificate-driven block finalization.
3. Spider VM with deterministic execution and resource accounting.
4. Independent-operator Testnet, economic security, fuzzing, external audits, mainnet readiness review.
