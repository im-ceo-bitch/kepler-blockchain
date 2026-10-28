# Spider Chain v0.3 (Research / DEVNET Only)

> **Not production software.** This project is a locally testable research implementation of the Spider Protocol. No validator consensus, finality, real USDT, audited cryptography implementation or secure public networking. **Do not use with real funds.**

## v0.3 — Local P2P transport and block synchronization

- Versioned bounded-length TCP P2P messages (localhost only)
- Handshake checks protocol version, chain ID and exact Genesis hash
- Receive a signed devnet transaction and create an **unfinalized** test block
- Sync blocks to another node after independently checking the block and state
- Reject different Genesis, divergent histories and corrupt messages
- Persistence and loopback JSON RPC from v0.2 retained
- Independent integration tests for two nodes, restart recovery and forks

Read [docs/P2P_V03.md](docs/P2P_V03.md) for commands and security limitations.

# SPIDER CHAIN

**Spider Protocol v0.1 — independent Layer-1 research implementation.**

> [!WARNING]
> **NOT production-ready.** No BFT consensus, no P2P network, no persistent state, no validator economics, no smart-contract VM, no real USDT, no security audit. The included keys are public and insecure demo keys. **Do not use with real funds.**

Spider Chain is a new **independent blockchain implementation** written in Rust. It does **not** depend on Ethereum, Cosmos SDK, CometBFT, an existing blockchain node, or a third-party payment service. It uses established software libraries for SHA-256, Ed25519 signatures, Bech32m addresses, and data serialization. Those are building blocks, not external blockchain services.

## Vision

Move significant value across borders with fast settlement and small, transparent fees. A sender who transfers **100,000 USDT** must be able to have **100,000 USDT** reach the recipient, while the blockchain fee is charged **separately in SPD**. The long-term product goal is fees near **$0.50–$1 USD equivalent** for standard transfers. USD-pegged fees are **not implemented**: they require a trustworthy market-price mechanism and congestion rules. A USD target is not a guarantee.

**Real USDT** can only be supported after an appropriately authorized, backed, and verified integration/deployment. The `tUSD` asset included here is fictional, has zero monetary value, and is **not** USDT / Tether.

## What actually works in this source tree

- Deterministic genesis creation and initial asset-supply accounting;
- Native coin identifier `SPD` (9 decimals) and registered **test-only** asset `tUSD` (6 decimals);
- Ed25519 transaction signing and strict signature verification;
- Bech32m `spider1...` addresses derived from a SHA-256 public-key digest;
- Chain-ID separation, transaction nonce, expiry, replay/tamper rejection;
- Checked integer account balances, fees charged only in SPD, atomic transfers;
- Deterministic local block construction and independent block-root/state-root verification;
- Transaction Merkle root and canonical state commitment (**not yet a sparse Merkle state tree**);
- Automated Rust unit/integration tests and a GitHub Actions workflow;
- Single-machine demo of **100,000.000000 tUSD** with an independent SPD fee.

### Local demo

Requirements: Rust stable and Cargo. No Docker, existing chain, account, or external node is required.

```bash
cargo test --all-targets
cargo run --bin spider-node -- demo
```

The demo prints a fictitious local test block and confirms the amount transferred. It uses **hard-coded, publicly known keys**, **not** a wallet or secure key manager. No mainnet funds should ever be sent to any associated addresses.

### Start a repository on GitHub

1. GitHub > **New repository** > name: `spider-chain` > **Private** > create repository **without** README, .gitignore or a license (they are already in this ZIP).
2. Extract the provided `spider-chain-v01.zip` **at the repository root** (so `Cargo.toml` sits at the root); GitHub does not automatically unpack ZIP uploads.
3. Commit/push the files. GitHub Actions runs the Rust build, automated tests and local demo on push.
4. **iPhone-only alternative:** follow [`docs/MOBILE_GITHUB.md`](docs/MOBILE_GITHUB.md) and the separately supplied one-time `spider-chain-bootstrap.yml` workflow to import the ZIP entirely through GitHub Actions.
5. Keep repository private while protocol and wallet security are unresolved.

Alternative from a computer with git:

```bash
git init
git add .
git commit -m "feat(chain): bootstrap independent Spider Protocol v0.1"
git branch -M main
git remote add origin https://github.com/YOUR-ACCOUNT/spider-chain.git
git push -u origin main
```

The current archive is **source code**, not a remotely created GitHub repository. ChatGPT had no authenticated GitHub write connection for this step.

### Modules

| Directory | Meaning |
|---|---|
| `src/address.rs` | Spider Bech32m addresses |
| `src/crypto.rs` | Ed25519 signatures |
| `src/codec.rs` | Domain-separated canonical binary encoding and SHA-256 |
| `src/tx.rs` | Native/registered-asset transfer format |
| `src/ledger.rs` | Accounts, genesis, atomic state transitions, fee accounting |
| `src/block.rs` | Local blocks, transaction Merkle commitment |
| `src/main.rs` | Deterministic research demo only, not a network daemon |
| `tests/` | Protocol safety and transfer tests |
| `docs/` | Design, threat model, milestones and open decisions |

## Important boundaries

- `SPD` issuance in the included private demo is fictional and **does not** establish the final tokenomics. There is no mainnet or market-value coin yet.
- **No** Bitcoin, Ethereum, Solana or USDT asset is imported, bridged or issued. A future Spider Wallet can work with independent chain adapters without making those other blockchains part of Spider Chain.
- This prototype uses a **flat SHA-256 state commitment**. Versioned state proofs and a verifiable sparse Merkle tree are scheduled for later; do not market the present root as a proof-capable Merkle state root.
- `spider-node` has **no networking**. Block creation is a local test harness, NOT BFT finality. There are no live validators.
- **No code is audited**. Validators, fork choice, disk persistence, slashing, price oracles, VM, and final consensus parameters are not implemented.
- Do not use external real-world balances, USD price feeds, or private user keys in this demo.

## Engineering sequence

1. **Stage 1 — Ledger baseline (this repository):** deterministic blocks, SPD + fictional test asset, signatures, replay defense, arithmetic safety, tests.
2. **Stage 2 — Durable node + P2P:** binary wire protocol, authenticated peers, persistent storage, state replay, sync, basic RPC.
3. **Stage 3 — SpiderBFT:** consensus spec, locked rounds, voting-power weights, quorum certificates, safety/liveness proofs, slashing protection, adversarial testing.
4. **Stage 4 — Spider VM:** a bounded deterministic VM, contract storage, gas schedule, safe contract calls, token factory.
5. **Stage 5 — Testnet and audited economics:** independent validators, fuzzing, benchmarks, economics simulations, external audit.
6. **Stage 6 — Mainnet only after security & legal review:** frozen spec, genesis allocation, launches under independent validation.

See [`docs/PROTOCOL.md`](docs/PROTOCOL.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) [`docs/DECISIONS.md`](docs/DECISIONS.md), [`docs/SPIDERBFT.md`](docs/SPIDERBFT.md) and [`docs/SPIDER_VM.md`](docs/SPIDER_VM.md).

## New in v0.2 — local node foundation

This release adds **single-process local Devnet** components, not distributed SpiderBFT:

- Durable numbered block files and strict replay verification from a fixed `genesis.json`.
- Files synced before an HTTP success response; invalid or missing blocks cause recovery failure.
- One-process `LOCK` for state directory; no automatic stale-lock takeover.
- Loopback-only JSON RPC on `127.0.0.1:7741` with bounded request sizes.
- Submit **signed** devnet transfers, view balances/nonces, manually produce a local block.
- Integration contract and a read-only Swift reference client in `integration/`.

```bash
cargo test --all-targets
cargo run --bin spider-node -- serve ./spider-devnet-data 7741
# second terminal:
curl http://127.0.0.1:7741/v1/status
```

Consult `docs/RPC_V02.md` and `docs/WALLET_COMPATIBILITY.md` before connecting any client.
**No P2P / BFT, no finality, no production USDT, no $1 fee peg. Never use for real value.**
