# Spider Protocol v0.2 — Research Specification

**Status:** unreviewed experimental draft; not mainnet consensus specification.

## Intent

Spider is an independently implemented Layer 1 for transfers of native SPD and registered assets. The envisioned payment UX is `100,000 USDT sent / 100,000 USDT received / separate fee paid in SPD`. There is no USDT in this prototype. The demo token `tUSD` is neither redeemable nor backed.

## Data model

- State is `(chain_id, assets, accounts, fee_pool_spd, genesis_hash, blocks)`.
- Accounts are keyed by lowercase Bech32m addresses, HRP `spider`, SHA-256(pubkey)[0:20].
- Native SPD has **9 decimal places**; `tUSD` is a nonmonetary devnet test asset with **6 decimals**.
- Balances, amount, gas and fee are integer `u64` atomic units with checked arithmetic.
- Initial supplies must equal the sum of asset balances in Genesis; an unknown asset fails validation.
- Fees are debited in SPD, not from the transferred asset. Failed local transitions are atomic and do not mutate the ledger.

## Transfer signing

`SignedTransfer = { payload: Transfer, public_key: hex(32 bytes), signature: hex(64 bytes) }`.

`Transfer` fields in canonical order: `chain_id`, `sender`, `recipient`, `asset_id`, `amount`, `nonce`, `gas_limit`, `max_fee_per_gas`, `expiry_height`.

Signing preimage is literal domain `SPIDER/TX/TRANSFER/V1\0`, followed by strings encoded as `u32BE byte_length || UTF-8`, and unsigned integers as `u64BE` in the above field order. No JSON is ever signed. Sign using Ed25519; verify strictly. A valid public key must derive exactly the `sender` address.

`nonce` must equal current account nonce, then increases by one on success. `chain_id` must equal the ledger chain ID. `expiry_height` must be >= the proposed block height.

## Gas

For this research prototype, a standard transfer uses precisely `21,000` units. `max_fee_per_gas` is presently the charged per-unit price, not a dynamic auction bid; final fee is `21,000 × max_fee_per_gas` SPD atomic units. `gas_limit` must be >= 21,000. This is **not a dollar fee** and is not necessarily compatible with future smart-contract gas. Pricing, congestion, anti-spam and validator payouts remain open design work.

No amount-proportional fee. Transferring 100,000 test tokens is computationally almost identical to transferring 100.

## Blocks

For each block: `height`, `prev_hash`, `timestamp_ms`, `transactions`, `transactions_root`, `state_root`, `hash`.

- Transaction tree: domain-separated SHA-256 leaf and internal nodes; odd last node repeated.
- State commitment: canonical traversal of sorted asset and account maps hashed with SHA-256. This is **not** yet a sparse Merkle tree. It does not provide efficient inclusion/non-inclusion proofs.
- Block hash: domain-separated SHA-256 over height, parent hash, timestamp, transaction tree hash and state hash, with fixed binary field ordering.
- Blocks can be constructed locally and independently verified by replay. A valid *local* block is **not** consensus-finalized or globally authoritative.

No P2P sync or validators in this version. v0.2 local node can durably persist replay-verified blocks and serve loopback-only RPC. Timestamp is caller-supplied and only checked to be non-decreasing. Network-time handling needs a future consensus design.

## Economics / real USDT

The user-experience **target** for an ordinary future transfer is a fee around $0.50–$1 USD equivalent, paid in SPD **in addition to** the transferred amount. A guaranteed USD price is impossible using a floating-price SPD alone without an external reference price / oracle or trusted quote. A future standard must define freshness, manipulation resistance, congestion behavior and safe failure when the price cannot be verified.

USDT is issued by a third party. A token merely named `USDT` cannot be represented as genuine Tether. The implementation intentionally rejects transfers of unregistered assets such as `USDT`.

Mainnet supply, allocation, reserve, validator reward schedule, inflation policy, governance and slashing **have not been finalized**. Do not ship a real token or permanent genesis allocation based on the demo values.

## Non-goals for v0.1

No smart-contract deployment, validator consensus, wallet key storage, public RPC, real cross-border payment services, exchange, asset bridge, fiat rails, or real-money custody.
