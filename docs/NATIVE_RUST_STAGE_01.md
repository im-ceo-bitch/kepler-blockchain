# Spyder Native Rust Architecture 1.0 — Stage 01

Status: source implementation candidate; compilation and Rust tests must pass in the existing ZIP installer. This is not a Mainnet release, security audit, or live deployment.

## Four stages
1. Native Gateway Foundation: shared bounded loopback HTTP and Identity Gateway.
2. Native Wallet Gateway: exact transfer validation, existing SQLite queue compatibility, bounded fair replay, failure recovery and cutover.
3. Native Secure Transport: mTLS transport/relay and peer integration; preserve trust pins and security gates.
4. Native Operations & Final Acceptance: Genesis/operations CLI, service launchers, release gates, dependency inventory, Python-free runtime acceptance. Independent Python models/tests and Swift clients remain.

## Stage 01 contract

`spider-identity-gateway` is an auto-discovered Cargo binary. It uses the existing locked serde_json and subtle 2.6.1 (previously transitive, now direct); no new resolved package is introduced. Its HTTP implementation supports only one request per loopback connection and explicit Content-Length. It does not terminate TLS. Keep the trusted reverse proxy and firewall; never expose validator ports. It is still an experimental single-connection lab gateway, not a public production HTTP server.

| Interface | Contract |
|---|---|
| Listen | 127.0.0.1:29330 |
| Certified read | 127.0.0.1:29320 |
| Submit | 127.0.0.1:29310 |
| GET | /v1/status, /v1/identity/snapshot, /v1/identity/evidence/{positive 1–19 digit height}, /v1/identity/records/{64 lowercase hex} |
| POST | /v1/identity/operations only |
| Auth | Bearer token, 64 lowercase hex; regular private token file, chmod 600 on Unix |
| Limits | 24 reads/s, 2 writes/s, 4096-byte POST, 24 MiB response, 8 KiB HTTP headers |
| Deadline | 5 seconds per inbound read, outbound I/O phase and response write; connection timeout 5 seconds |
| Semantics | 202 is local queue acceptance only; no finality, payment, issuance or keys |

Forward original body and upstream status/JSON bytes without forwarding client authentication or other client headers. Reject duplicate critical headers, transfer encoding, upgrades, invalid framing, unexpected routes and invalid upstream JSON. Close each connection; buffered extra request bytes are rejected, later bytes are never interpreted as another request. More restrictive framing checks can return 400/413 before auth, and unknown HTTP methods return 405. The upstream must provide Content-Length (true for current Rust certified RPC/ingress). The Python legacy implementation remains as an independent parity reference and manual rollback option, not an automatic fallback. No validator, monetary, ledger, identity signature or consensus logic changes.

## Build / acceptance

```sh
cargo check --locked --all-targets
cargo test --locked --all-targets
cargo build --locked --release --bin spider-validator --bin spider-identity-gateway
```

Existing `spider-upgrade.yml` stages, formats, compiles, tests and lints the patch before committing. Do not bypass this gate. Existing Python tests exercise the legacy reference, not the native binary. New Rust unit/transport tests cover route isolation, framing, authentication, rate limits, exact forwarding and malformed upstream responses. A native end-to-end identity lab rehearsal is still required before replacing any active service.

## Run

```sh
# direct gateway (requires existing private token and running identity lab upstreams)
target/release/spider-identity-gateway --listen 29330 --read-port 29320 --submit-port 29310 --token-file /private/path/gateway.token
# existing lab supervisor now starts the native gateway by default
python3 testnet/identity_lab.py run /path/to/existing/identity-lab --binary target/release/spider-validator
```

The supervisor requires the native gateway next to the validator binary, or `--gateway-binary PATH`. It fails before starting validators if the binary is absent. Python remains for the supervisor at this stage. Do not start a second supervisor or gateway on active ports. Stop the prior gateway, verify the token permissions and network pins, start the native binary with unchanged ports, then rehearse authorized reads and test-only signed identity operations. Rollback: stop the native gateway and start the previous Python gateway with the same args. No state migrations are needed for this stateless gateway. Do not change live Mainnet/Devnet settings or issue assets.
