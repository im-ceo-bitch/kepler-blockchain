# Block 3 wallet bridge verification — 2026-10-31

This is a cumulative ZIP **candidate** built on the prior Block 3 stage 6.

Tests executed in the authoring environment:
- Gateway Python unittest: **7/7 passed** (mock certified reader/ingress).
- Rust-compatible canonical signing preimage and txid: matched the repository's
  `test-vectors/transfer-v1.json`, independent Ed25519 signature verification
  passed via Python cryptography.
- Swift sources: parsed with Swift 6.2 and type-checked against a stand-in
  CryptoKit interface (Linux has no Apple CryptoKit implementation).
- Archive: strict Installer name/size/symlink/path validation, Python zip CRC,
  overlay verification on the Block 2 candidate, and Block 1 SHA-256 gates.
- Existing research Python BFT model checks were executed separately.

**Not executed locally:** Xcode compilation, real iOS CryptoKit fixture test,
new Rust `cargo check`, `cargo test`, `cargo clippy`, and end-to-end real four
validator + HTTPS + iPhone transaction finalization. GitHub CI and the live
lab must pass before deployment or claims of functional integration.

This is a private DEVNET integration candidate only. Not a public P2P network,
not a production consensus release, not real SPD/USDT, not a safety audit.
