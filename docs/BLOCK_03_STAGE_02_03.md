# Spider Chain — Block 3 Stage 2/3 (development candidate)

## What is implemented

This cumulative patch **includes Stage 1**, which was not yet installed in
`main`, and adds a shared-journal service:

- `certified_sync::serve_live_sessions`: read-only peer evidence service whose
  journal can advance as independently verified blocks arrive.
- `certified_sync::sync_shared`: bounded 32-block catch-up batch with network
  I/O **outside** the journal mutex, followed by fresh height checking and
  certificate-only append under the single-owner lock.
- `spider-certified-daemon`: simultaneously hosts read-only certified evidence,
  performs rotating static-peer catch-up with reconnect/backoff and serves
  certified-state HTTP. All connections are **restricted to 127.0.0.1**.
- `certified_rpc::serve_wallet_rpc`: a read-only HTTP interface for a *local*
  wallet simulator. No signing, transaction submission, block production,
  faucet, real tokens or USDT integration.
- Rust regression tests: two-height certified import, replay, network mismatch,
  forged signatures, common-history divergence, concurrent shared-state sync,
  HTTP status, balance and forbidden broadcast.

### Running the research daemon

Each node requires its **own journal directory** and the *same* genesis and
validator-set files. Source journals must already contain valid evidence from
SpiderBFT; the daemon cannot forge or create new blocks.

```bash
# On one host, separate terminal windows:
cargo run --bin spider-certified-daemon -- ./journal-a ./genesis.json ./validators.json 8841 8941 8842
cargo run --bin spider-certified-daemon -- ./journal-b ./genesis.json ./validators.json 8842 8942 8841

# Wallet read-only development API (same host):
curl http://127.0.0.1:8941/v1/status
curl http://127.0.0.1:8941/v1/assets
curl http://127.0.0.1:8941/v1/fees
curl http://127.0.0.1:8941/v1/accounts/<valid-spider-address>
curl http://127.0.0.1:8941/v1/blocks/1
curl http://127.0.0.1:8941/v1/transactions/<lowercase-64-char-txid>
```

Balances and nonces are **integer atomic units** from the last independently
verified ledger state. HTTP does not allow POST and makes no assertion that
SpiderBFT has been security-audited or is ready for production value.

### Release verification

```bash
python3 tools/block1_release_gate.py
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
cargo test --lib certified_sync -- --nocapture
cargo test --lib certified_rpc -- --nocapture
```

## Important architectural limitations — Block 3 is NOT complete

1. Public authenticated encrypted P2P transport, certificate validation of
   transport identities and replay protection are **not** implemented; TCP is
   plaintext and bound to loopback as a deliberate security restriction.
2. A static peer list is configured manually. Secure discovery, admission,
   rate limits across peers and adaptive abuse response are **not** implemented.
3. Validator reactor / transaction mempool are **not yet combined** with this
   read-only certified catch-up daemon. No reliable BFT-finalized live
   broadcast path from iOS to the consensus network exists.
4. For an iPhone on a separate network an audited HTTPS gateway and threat
   review are required. Do not bind these endpoints to a public address,
   forward the cleartext port or insert real wallets/private keys.
5. Multi-host Byzantine network tests, mobile E2E tests and independent audit
   have **not** been performed. Real SPD value and real USDT are unsupported.

This is a **CI candidate**, not a declaration that the entire Block 3 has
passed integration or production readiness.
