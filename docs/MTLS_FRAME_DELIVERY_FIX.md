# mTLS frame delivery regression — 2026-12-11

GitHub Actions log `logs_131861819307.zip`: the ZIP installer extracted
24 files and compiled Rust, but `wallet_gateway_devnet_contract_python_gate`
failed because `test_real_encrypted_peer_bridge_forwards_single_consensus_frame`
reported `ConnectionError('truncated consensus frame')`. The prior test
synchronization fix was already installed. The trace establishes truncation,
not a packet-level root cause.

Changes to the existing DEVNET relay (not the separate Mainnet TLS reader):

- Stage a complete size-checked frame before forwarding it or connecting to
  the receiving plaintext validator. Max payload remains 4 MiB; concurrent
  sessions remain bounded. This trades streaming memory use for frame staging.
- Disable unused TLS 1.3 server session tickets on these one-shot connections.
- Exchange TLS close_notify using unwrap with the existing timeout, instead of
  immediately closing after sendall. This removes a potential premature-close
  race with pending TLS control records. It is not an application delivery ACK.
- Half-close the plaintext write side after forwarding the full frame.
- Retain mutual CA verification, hostname verification, certificate pinning,
  loopback restrictions, and the original positive and negative tests.

Regression tests: fragmented frames up to 4 MiB; authenticated truncated input
must not reach the plaintext listener. Local Python suites: gateway 18/18,
testnet 114/114, research 6/6. Historical baseline: 50 files unchanged.
Full Rust CI and production acceptance are still required. No Mainnet activation
or monetary-policy changes are included.
