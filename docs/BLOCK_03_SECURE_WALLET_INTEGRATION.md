# Block 3: private multi-host mTLS transport + iOS Wallet integration candidate

This update is **incremental** on the previously successfully installed Wallet bridge.
The ZIP Installer removes `spider-update.zip` after applying the candidate.
Never upload an old Block 3 archive again after this one.

## Exact security model

- Rust SpiderBFT and its trusted journal, wallet RPC and transaction ingress **remain bound to 127.0.0.1**. The updated transport is an **external** native Rust TLS 1.3 bridge (`target/release/spider-mtls-relay`; legacy `gateway/spider_mtls_relay.py` is retained for reference) with mutual certificate authentication, an explicit peer certificate SHA-256 allowlist, and DNS/SAN validation of the server identity.
- This is a static topology for four privately configured validator nodes. It is not open peer discovery, stake governance, independently audited BFT security, a public P2P network, or Mainnet.
- Each BFT message is one existing bounded Rust frame transferred over TLS. Peers receive **no access** to the wallet's HTTPS token and no private transaction-signing key.
- All validator certification and signatures are verified by Rust, not the TLS bridge. TLS security cannot make invalid consensus safe.
- Native Wallet gateway independently verifies Ed25519 signatures *and* that the sender address matches the signing public key **before** persisting a signed transaction. Python signature tests retain their independent `cryptography` reference; the native service does not depend on it. `HTTP 202` is strictly queued, not finalized.

## Four-server private Devnet wiring (static peers)

After successful ZIP Installer and Cargo.lock resolution, build `cargo build --locked --release --bin spider-mtls-relay`. Stop the old relay before switching. Use unique physical server hostnames and static outbound/inbound ports, private CA and separate Ed25519/TLS identities. Generate short-lived certificates with server DNS SAN, clientAuth/serverAuth as needed. Keep CA signing key offline, and server private keys chmod 600 and out of Git. Record each peer's SHA-256 **DER certificate** digest from `openssl x509 -in peer.pem -outform DER | sha256sum` and approve only intended validator identities.

Example **on server B** (run behind firewall allowlist of the other three fixed server IPs):

```sh
target/release/spider-mtls-relay server \
  --listen 0.0.0.0:28000 --forward 127.0.0.1:27000 \
  --ca /secure/tls/ca.pem --cert /secure/tls/node-b.pem --key /secure/tls/node-b.key \
  --peer-sha256 <client-a-certificate-der-sha256> \
  --peer-sha256 <client-c-certificate-der-sha256> \
  --peer-sha256 <client-d-certificate-der-sha256>
```

Example **on server A**, local outbound connector for B (unique local port for each remote peer):

```sh
target/release/spider-mtls-relay client \
  --listen 127.0.0.1:27001 --forward node-b.internal:28000 \
  --server-name node-b.internal \
  --ca /secure/tls/ca.pem --cert /secure/tls/node-a.pem --key /secure/tls/node-a.key \
  --peer-sha256 <server-b-certificate-der-sha256>
```

Server A's Rust validator uses `listen: "127.0.0.1:27000"` and `peers:` containing the *three distinct local connector ports*, including `127.0.0.1:27001` for B. The remote Rust validator likewise runs only on its own loopback `:27000` and replies to A through its own local outbound connector. These TCP messages are deliberately one-way; each validator has 3 outbound connectors and 1 inbound TLS relay. Bind only the TLS server to a network-facing interface, and restrict that port to peer IPs with a host firewall. An untrusted/unpinned TLS identity is rejected, even if issued by the same CA.

Do not put this transport on the public Internet without proper host hardening, key management, independent pen testing, monitoring, firewall policy, and denial-of-service assessment. Configure automatic restart, rotation of certificates/pins, disk backups and health checks; certificate expiration **stops connectivity** by design.

## Wallet-to-chain integration

1. On the **chain repo**, upload the new `spider-update.zip` to the root and require green **ZIP Installer** and **Rust checks**. This update uses the preceding installed wallet-bridge files as its baseline.
2. Deploy four validators with same genesis/set but different signer keys, and confirm certified block progress and recovery after forcibly stopping/starting a node. Configure mTLS connections as above; tests in CI run the relay in localhost with disposable certs and do not prove Internet-level performance.
3. Deploy `target/release/spider-wallet-gateway` (build with `cargo build --locked --release --bin spider-wallet-gateway`) via a supervisor, accessible only through an authenticated **Caddy HTTPS reverse proxy**, using a permission-checked token file and SQLite directory. Do not expose `tx_listen`, `wallet_listen`, or Rust BFT ports publicly. The native gateway has no Python runtime requirement. Python compatibility tests still use `cryptography>=42`. Bind gateway and internal services to loopback.
4. In **Spider Wallet iOS**, import these sources into the actual app target: `integration/SpiderDevnetSigner.swift`, `SpiderCertifiedWalletClient.swift`, `SpiderWalletDevnetBridge.swift`. Wire a Keychain-owned Ed25519 private key to the bridge. Do **not** assume an existing 10-word seed maps to Ed25519 without a specified and tested derivation standard. Use a separate explicitly labeled test key if necessary.
5. Pass the HTTPS origin, expected genesis and chain ID, and a per-device DEVNET bearer token loaded from Keychain to `SpiderCertifiedWalletClient`. Never hardcode the token, include it in crash reports, or give it to the validator. Use the bridge to send **test SPD only**; show `queued` / `pending` until `certifiedConfirmation()` returns finalized with height and block hash. Persist pending txids and restore on app relaunch to avoid reusing a nonce while the transaction is unconfirmed.
6. Perform the **real** iPhone → HTTPS → signed queue → local ingress → gossip → four-node BFT → certified ledger → iPhone test and document outcomes. CI compiles Rust, but there is no real iOS SDK or four-server deployment in the authoring environment.

Optional read-only public gateway smoke test (no money moves):

```sh
python3 gateway/block3_wallet_smoke.py \
  --url https://your-devnet-host.example --token-file /secure/token \
  --chain-id spider-devnet-1 --genesis-hash <real-64-char-genesis-hash> \
  --account <funded-test-spider-address>
```

To explicitly test a transfer, provide `--signed-json /secure/signed-test-transfer.json`; it must already contain a correct signature, available test funds, a fresh nonce and acceptable expiry. The test fails rather than claiming success until certified inclusion is observed.

## Verification and release gate

- `python3 -m unittest discover -s gateway/tests -p 'test_*.py' -v` tests real TLS 1.3, CA and pinned client certificates, bounded BFT forwarding, false signatures, queue persistence, and status isolation with mock backends.
- `python3 tools/block1_core_gate.py` and `python3 tools/block1_release_gate.py` must pass. No protected Block 1 file may change.
- The updated `tests/bft_reactor.rs` invokes the complete gateway test discovery under `cargo test --all-targets` (previously ran only `test_gateway.py`).
- The Swift files should pass Xcode build and XCTest on the actual iOS app. Swift parsing/type-checking outside Xcode is not a replacement.
- **Not production complete:** static peers instead of dynamic discovery, no live remote four-validator/fault-injection test yet, no independent consensus/security audit, and no verified iPhone end-to-end. There is no real-money SPD/USDT path, bridge, or mainnet token issuance.
