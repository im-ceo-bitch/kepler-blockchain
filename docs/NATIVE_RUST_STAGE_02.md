# Native Rust Architecture — Stage 02: Wallet Gateway

Scope: DEVNET research only. This cumulative patch includes Stage 01. It does not modify consensus, monetary policy, genesis, validator journals, the iOS wire protocol, or enable Mainnet / real SPD. No private keys are accepted or stored.

## Runtime contract

- `spider-wallet-gateway` uses the same CLI switches and default ports as the previous Python gateway. Local testnet supervisor selects the Rust binary adjacent to `spider-validator`; no automatic Python fallback.
- Loopback IPv4 only. Keep Caddy HTTPS termination and existing firewall boundaries. Bearer token comes from a private file, not command-line secret. Existing global limits: 120 reads and 20 posts per 60 seconds; 32 connection slots; bounded HTTP framing and 64 KiB body/response.
- Route allowlist preserves status, assets, fees, account/history, block and transaction-status endpoints. `/v1/network-capabilities` remains local, authenticated and DEVNET-only. Identity/admin/Mainnet routes are denied.
- Uses canonical `SignedTransfer`/Ed25519/Bech32m/transaction ID code from the chain. Unknown/duplicate fields, wrong chain, noncanonical signatures and tampered signed payloads fail closed. Recipient checksum verification is stricter than the legacy regex. The shared HTTP parser also rejects ambiguous framing and accepts standard JSON media-type parameters.
- SQLite `signed_pending(id TEXT PRIMARY KEY, body BLOB NOT NULL, created INTEGER NOT NULL)` is unchanged. WAL, FULL synchronous commits, max 256 entries, idempotent insertion, 16-item round-robin replay page. SQLite is embedded via pinned `rusqlite` 0.32.1 (`bundled`). No Python runtime is needed by the gateway binary. Research tools/supervisor remain Python until a later stage.
- Persist before sending upstream. HTTP 202 is only a matching DEVNET unfinalized queue receipt. A newly inserted transaction explicitly rejected by ingress (400/422) is removed; an earlier pending transaction is retained even if a later submission/replay is rejected. Network errors and mismatched receipts retain pending data. Replay revalidates signature and ID and removes a pending row only upon matching ID + DEVNET chain + `finalized:true` from the configured certified reader. The gateway does not independently verify BFT certificates. Invalid/corrupted legacy rows are retained for operator review. No wall-clock eviction.
- Per-ID in-flight guard prevents simultaneous replay/submission within a process. Do not run two gateway processes against the same queue or use the same DB for different genesis instances. Queue directory must be private (0700), queue and sidecars private regular files (0600). No logs contain request bodies or tokens.

## Upgrade and rollback

1. Upload the cumulative `spider-update.zip` at the repository root. The existing installer runs formatting, check, all-target tests and clippy on a staged candidate. The Stage 01–04 cumulative archive leaves the existing Cargo.lock in place; the added dependencies must be resolved by the installer's non-locked Cargo commands, which commit the resolved lockfile only on success. Do not use `--locked` until that install succeeds.
2. Stop the old gateway before switching. Back up the existing private SQLite DB and its WAL/SHM safely after shutdown (or use the SQLite backup API); do not delete or reinitialize pending transfers. Keep token, ports, genesis and journal unchanged. Check private file permissions and correct instance identity.
3. Build and run:

```sh
cargo build --locked --release --bin spider-validator --bin spider-identity-gateway --bin spider-wallet-gateway --bin spider-ops
target/release/spider-ops run node-data/local-testnet target/release/spider-validator --with-gateway
```

For a separately supervised gateway, point the service to `target/release/spider-wallet-gateway` with the same arguments. For rollback, stop the Rust service and restore the old Python executable/configuration; keep the existing SQLite queue (compatible schema). Never start both services together.

## Acceptance

- Native tests cover independent fixture, signature/field rejection, routes and auth, DEVNET capabilities, persist-before-relay, reopen, 202 not finality, mismatched ID/chain, immediate rejection, old queue retention, Python SQLite interoperability, capacity and fair replay.
- Existing Python gateway reference tests: 18 passed in authoring environment. Targeted local_testnet tests: 12 passed; identity gateway tests: 2 passed. SQL wrap-around and blob lookup checked independently via Python SQLite. Python syntax and shell syntax checked.
- Full Python testnet suite did not finish within execution limit. Rust compiler and Cargo unavailable in authoring environment: no native tests, Cargo resolution, build, or real four-validator acceptance executed. GitHub installer must succeed first. Run `bash testnet/verify.sh` and the real iOS-to-gateway DEVNET acceptance separately before any deployment claim.
