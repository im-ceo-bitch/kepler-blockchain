# Native Rust Architecture 1.0 — cumulative stages 01–04

**Status: source candidate, private DEVNET and offline rehearsal only. NOT a verified build or Mainnet activation.**

## Stage 03 — static mTLS relay

`spider-mtls-relay` uses rustls 0.23 (ring), TLS 1.3 only, private CA verification, DNS/IP certificate verification on the client, and mandatory SHA-256 leaf DER pins on both directions. TLS keys must be private regular files. Plaintext endpoints are restricted to IPv4 127.0.0.1; the server listener can be network-facing behind a firewall. No early data or session resumption. One original 4-byte big-endian length plus complete payload of 1 byte to 4 MiB is staged before forwarding; no new frame magic or signing commands. Maximum 32 simultaneous sessions, 5-second absolute session I/O deadline and up to 3 seconds to connect; DNS is resolved once on startup (restart on address change). No signed frame logging. TLS close is transport cleanup, not acknowledgement of consensus. The independent V3/M01R research transports are not converted to this protocol or activated.

Build after installer resolves the lock:

```sh
cargo build --locked --release --bin spider-mtls-relay
# Replace only the executable in the former Python relay command:
target/release/spider-mtls-relay server --listen 0.0.0.0:28000 --forward 127.0.0.1:27000 --ca /secure/ca.pem --cert /secure/node.pem --key /secure/node.key --peer-sha256 PIN
# Client mode requires --server-name matching the remote certificate.
```

`PIN` is a placeholder, not an actual certificate hash. Use the existing private CA, certificate and approved pins. Stop the old service before starting the new one. Do not expose local validator endpoints. Native tests cover length/truncation, loopback, pin matching, disposable real TLS certificates, wrong client/server pins and hostname. Existing Python relay is retained as reference; a live four-host interoperability/restart/partition test remains required.

## Stage 04 — operations

```sh
cargo build --locked --release --bin spider-validator --bin spider-identity-gateway --bin spider-wallet-gateway --bin spider-mtls-relay --bin spider-ops --bin spider-issuance-check
mkdir -p node-data
target/release/spider-ops init node-data/native-lab 28600
target/release/spider-ops check node-data/native-lab
target/release/spider-ops run node-data/native-lab target/release/spider-validator --with-gateway
# in another terminal:
target/release/spider-ops status node-data/native-lab 1
target/release/spider-ops monetary 0
```

`init` generates fresh OS-random test-only keys and private files; it refuses an existing directory. `check` validates the legacy manifest, separate keys, genesis commitment, port mesh and file permissions. Existing lab instances are reused with `check` and `run`, not `init`. `run` uses a foreground supervisor, shared advisory lock file, private child logs, bounded local config and native Wallet Gateway. Ctrl+C/SIGTERM causes child cleanup (forced termination; WAL recovery must be tested). A supervisor killed with SIGKILL may leave children alive; for persistent service use an isolated Linux systemd cgroup with `KillMode=control-group`, do not automatically restart over surviving children, and verify old processes stopped before restarting. `status` compares one common height and validates native block hash, transaction Merkle root, signatures and parent link against each local certified RPC. It is not independent certificate validation or a public chain monitor.

Offline genesis: `spider-issuance-check prepare --spec SPEC --out NEW_FILE [--mainnet]` generates the same candidate format as `testnet/private_spd.py` using the canonical ledger and ValidatorSet. `spider-issuance-check CANDIDATE PROOFS` verifies strict possession proofs as before. The prepare path refuses weak/demo keys, custody overlap, wrong allocation or supply, duplicate validators/allocations, overwrite and oversized input. No keys are generated for Mainnet, no node launch, no live issuance. `monetary ELAPSED_MS` uses the existing Rust M-01 exact arithmetic, not a new monetary engine; values are decimal strings to avoid JSON precision loss. No monetary parameters changed.

The independent Python transfer/restart acceptance harness, Identity lab orchestration, offline Mainnet preflight/review/rehearsal tools, models and interoperability tests remain. They are development and acceptance utilities, not dependencies of the new Rust Devnet processes. Swift client integration remains. No claim that every Python file has been ported.

## Installer and acceptance

Stages 01–04 are cumulative, relative to the supplied `kepler-blockchain-main.zip`. The old Block 01 digest gate also froze Cargo manifests, so stage 01/02 dependency changes would fail it. This patch preserves both historical manifest files and all 48 other frozen source digests; it explicitly allows only six reviewed new dependency declarations, reconstructs and verifies the original Cargo.toml bytes, and checks the resolved lock's root/dependency sources. No protected hashes are recalculated. Cargo still validates registry checksums. The installer runs non-locked Cargo check/test and commits the resolved Cargo.lock; the patch intentionally does not replace Cargo.lock with an unverified hand-edited one. `--locked` is for the installed tree only. No `.github` paths, state, keys, or ZIP recursion in the archive.

Executed in authoring environment: 18 existing gateway tests, 7 private SPD tests, 20 monetary tests, 12 local Testnet tests, 2 Identity gateway tests (59 total). Historical non-Cargo digest verification passed; release gate correctly rejects the unresolved dependency lock. Native unit/contract tests were added but not executed. Rust toolchain and external DNS unavailable; no Rust formatting, Cargo resolution, native compilation, Clippy or native E2E confirmed. The existing ZIP Installer must be green first. It requires Python cryptography for the preexisting independent gateway tests, and OpenSSL for disposable TLS tests. Run `bash testnet/verify.sh` on the installed tree; it includes the independent candidate parity and four-validator test transfer/restart acceptance. Do not replace production services until verified. No public Mainnet, staking/slashing, live money, or security audit is claimed.
