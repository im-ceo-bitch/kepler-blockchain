# Spider Wallet compatibility contract (v0.2)

The current Spider Wallet app is a separate SwiftUI repository. **This PR/ZIP does not edit or deploy Wallet.** The reference `integration/SpiderRPCClient.swift` is the start of a read-only adapter and is not safe to point at a public server.

## Versioned contract

- Chain ID: `spider-devnet-1` (dev only)
- Address format: `spider1...`, Bech32m, SHA-256(pubkey) first 20 bytes
- Signing: Ed25519 over canonical `Transfer.signing_bytes()`; do **not** sign JSON
- SPD units: 9 decimals; `tUSD`: 6 decimals, unbacked test data
- Account RPC: `GET /v1/accounts/{address}` with **integer** atomic-unit balances and nonce
- Transfer submission: `POST /v1/transactions` with `SignedTransfer` JSON
- Never display accepted (`202`) / locally-blocked transactions as BFT finalized
- Never present `tUSD` as authentic Tether USDT

## Why direct iPhone remote connectivity is not yet supported

`spider-node serve` binds `127.0.0.1` for safety, so it is not remotely reachable from iPhone. Do not work around this by making a public HTTP RPC endpoint. The next network milestone is authenticated P2P, sound BFT finality, then hardened, TLS-terminated public read/write RPC.

Keep all signing and seed material local to the user device; the node must never accept a private key or seed phrase. Do not ship the publicly known devnet fixture keys in a production wallet.
