# Spider Chain — Block 3 stage 6: validator gossip + certified wallet contract

**Scope:** Research devnet only. This patch is a cumulative overlay on the last
installed Block 2. It includes all files from earlier Block 3 stage 1–5 archives;
no earlier Block 3 ZIP needs to be installed separately.

## Implemented in this stage

1. The existing local `POST /v1/transactions` intake still validates a signed
   transaction against the active SpiderBFT candidate state; it returns HTTP
   202 **queued locally**, not confirmed.
2. A bounded `signed_transfers_v1` batch shares the same loopback-only BFT
   process transport, after consensus frames. Incoming transfers are revalidated
   by `Reactor::submit()` against the receiver's own candidate state. Replay IDs
   already queued are idempotent. Maximum eight transfers per relay batch;
   mempool remains bounded by the preexisting 128-transfer limit.
3. A validator can optionally serve read-only certified state on `wallet_listen`
   in its existing private-lab JSON config. This reads **its own** Reactor's
   `FinalityJournal`, without opening an unrelated journal or simulator. The
   listener is localhost-only and handles at most one bounded request per tick.
4. `GET /v1/transactions/{lowercase-hex-id}/status` returns HTTP 200 and an
   explicit `finalized: false` when no verified evidence contains this ID.
   It only returns `finalized: true` when the transfer is present in the
   ledger reconstructed from authenticated BFT evidence. The existing
   `GET /v1/transactions/{id}` remains 404 on unknown IDs.
5. `integration/SpiderCertifiedWalletClient.swift` provides the reference iOS
   API contract: status, account, submit already-signed bytes, poll certified
   confirmation. It rejects non-HTTPS gateway URLs. **It does not sign keys**.

## Validator lab config (additional optional key)

```json
{
  "tx_listen": "127.0.0.1:28981",
  "wallet_listen": "127.0.0.1:28982"
}
```

These are **optional properties to merge into a complete existing private-lab
config** — not a standalone config. Each port must be distinct from the BFT
listen socket and configured peers. Neither listener may bind publicly.

## Expected wallet flow

1. Create/send signed transfer **locally on the iPhone**. Never upload a seed,
   mnemonic or private key to the server.
2. An HTTPS-authenticated gateway (NOT included) forwards the signed JSON
   bytes to the private validator's `POST /v1/transactions`. HTTP 202 only means
   queued locally.
3. Local BFT gossip relays pending transfers to other validators. A proposer
   may include the transfer in its candidate; no acceptance guarantee exists.
4. A private certified RPC returns verified state. The wallet polls
   `GET /v1/transactions/{id}/status`. Show *Confirmed (test SPD)* only when
   `finalized == true`; all other states remain pending or unknown.

## Mandatory before iOS over the Internet / Block 3 completion

- Deploy authenticated TLS termination with explicit peer allowlists and
  request-rate limiting (not implemented by this patch). **Never open the
  plaintext localhost services to a public interface or set ATS exceptions.**
- Provide permanent mempool persistence across restarts and end-to-end test
  submission, leader switching, certified import, and UI confirmation.
- Add authenticated encrypted server-to-server P2P for geographically
  independent validators. The current loopback transport is not encrypted.
- Complete four-validator network fault/recovery validation in GitHub CI.
- A successful `cargo test` is a build/test milestone, not a security proof or
  authorization to handle real money, real SPD or real USDT.

## Test commands in GitHub Actions

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

`tools/block1_release_gate.py` is expected to retain all 51 Block 1 hashes.
