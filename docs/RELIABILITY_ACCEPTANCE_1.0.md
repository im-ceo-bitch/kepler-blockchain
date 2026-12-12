# Spyder reliability and security acceptance 1.0

**Scope:** private single-host research Devnet, no live money, no existing state, no Mainnet activation. This increment adds an independent Python test driver for compiled Rust binaries; it makes no change to the Rust core, protocol parameters, manifests, existing services or production files. A local pass is not proof of Byzantine safety.

## Local gate

From a disposable Linux checkout of the updated repository (Python 3.11+, OpenSSL, stable Rust):

```sh
python3 -m pip install -r gateway/requirements-ci.txt
bash testnet/verify.sh
bash testnet/reliability_gate.sh
# On an isolated dedicated machine, run a long soak:
SPIDER_SOAK_SECONDS=86400 bash testnet/reliability_gate.sh
```

The first command suite is the existing broader acceptance gate. The new gate builds the three actual locked Rust binaries, generates new local test credentials through `spider-ops init`, cross-checks the instance with the existing independent Python validator, then exercises separate child processes. Ports 31600–31640 must be free; use `SPIDER_RELIABILITY_PORT` to change the base. No existing instance is accepted. No remote address or mainnet CLI is supported. Do not run it on a live validator host. Each phase must pass for overall pass; timeouts mean NO GO/unknown, not successful finality. The report contains results, not private keys. Private logs, state, seed files and database remain under ignored `node-data/`, do not upload them. A SIGKILL of the runner itself may leave children alive: use a disposable CI runner or dedicated cgroup; never restart over surviving signer processes. Normal interruption cleans up owned children. No deletion of journals or resetting of nonces.

| Gate | Required observation |
|---|---|
| Initial four nodes | Common height >=2; same block hash and state root; reject missing token and modified signed transaction; first signed transfer finalized on all four |
| One crash | Kill validator 3; other three finalize a new transfer; restart original validator with original disk/key and verify identical receipt and exact recipient balance |
| Below quorum | Kill validators 2 and 3; submit new transfer after both exits; neither surviving node finalizes it during >=12 seconds; restore same two and verify identical inclusion on four |
| Durable recovery | Sign next transaction while healthy; kill all validators; gateway returns 503 (not finality); kill gateway; independently read SQLite row and verify signed bytes; restart all five processes without resubmission; verify four matching receipts and exact balances, then observe queue row cleared |
| Controlled load and soak | Four concurrent authenticated reads per >=5 seconds; serial transfer at >=10 second intervals; continue comparing common checkpoints; verify all observed historical receipts and checkpoint hashes at end; report measured p95 latency and counts |

Load is deliberately below configured gateway quotas (120 GET and 20 POST per minute). This is not peak TPS or saturation testing. Serial transaction latency includes gateway submission and polling until all selected validators independently report inclusion. The driver checks transaction signatures, block commitments, parent links at sampled checkpoints, exact recipient balances, and agreement of Rust certified RPCs. It does **not** independently reconstruct the whole ledger or verify every BFT quorum certificate. Long soaks can expose growing memory/disk use; measure these separately via OS telemetry. Soak duration excludes setup and recovery; the final audit of observed receipts/checkpoints adds time. The 24h local mode is a requested duration, not an executed result.

## GitHub Actions

Install `spider-reliability.yml` separately at `.github/workflows/spider-reliability.yml` through an authorized commit. The ZIP installer intentionally forbids `.github/`; do not insert the workflow into the source patch. Dispatch **Spider Chain - Local reliability** manually after the ZIP installer is green. Select 300, 1800 or 3600 seconds. The workflow checks the locked tree, runs Rust tests and the new gate, and uploads only the structured `reliability.json` artifact; an absent report or failed job is not PASS. CI has a 120-minute timeout. 24h should run on a separate isolated machine. Existing ZIP installer is unchanged and does not automatically run this optional reliability workflow.

## Internal security review and release blockers

These are concrete review observations from the supplied source, not an independent audit or CVE scan.

| Priority | Observation | Closure evidence |
|---|---|---|
| High before public release | `src/tx.rs` signed payload binds chain ID but not genesis hash; independent labs reuse `spider-devnet-1`. Do not reuse funded signing keys across networks. | Versioned signing domain, migration plan, cross-genesis replay negative test; distinct chain IDs and audited wallet compatibility. |
| High before public release | `src/gateway/wallet.rs` reads a single configured certified RPC; the queue's removal check trusts that RPC's ID, chain and finalized flag. It does not verify an independent QC. | Verified finality proof or reviewed trust boundary, adversarial upstream tests, fail-closed behavior. |
| High before public release | `src/bin/spider-ops.rs` supervises local children; hard-killing the supervisor may leave them running. | Dedicated service/cgroup, operator lifecycle tests, isolated key custody, verify no surviving signers before restart. |
| High before public release | `src/bin/spider-mtls-relay.rs` is a static pinned transport; local reliability gate bypasses it and uses localhost gossip. | Four isolated hosts/operators over mTLS, key revocation/rotation and WAN partition/rejoin evidence. |
| High before public release | `testnet/local_testnet.py::verify_block` checks commitments/signatures, not full QC proof. This new driver inherits that scope. | Separate independent BFT proof verification and fault-injection campaign with malicious peers and packet partitions. |
| Open | Dependency advisories, supply chain and independent source audit not executed in authoring environment. | On exact commit run `cargo audit --file Cargo.lock` with reviewed RustSec tooling/current database; dependency provenance, secret scan, independent auditor report, fixes and retest. |

External independent review requires a qualified reviewer not involved in implementation. Provide exact commit, threat model, protocol specs, reproducible builds, test evidence and private disclosure channel. Audit consensus safety/liveness (including lock/round change), crash consistency and signing, transaction/replay domains, arithmetic/supply, gateways and identity access, TLS, dependency and operator security. Record finding severity, exploit conditions, owner, fix commit and re-test. Block public deployment on unresolved critical/high issues, failed safety tests or missing audit evidence. Add separate disk-full/torn-write/power-loss tests on disposable volumes, backup/restore drill, network partition/delay campaign and 24–72h telemetry soak. This patch does not implement or claim those tests. No change to M-01 or public issuance.

## Authoring checks

10 new Python oracle/runner unit tests passed. Existing 18 gateway regressions and 16 local testnet/acceptance controls passed (44 tests total). Frozen baseline gate passed (48 files). Python syntax and shell syntax checked. Rust toolchain absent locally; compiled E2E, soak, full Rust checks, WAN/partition, actual disk failure, dependency audit and external review not executed. No production readiness assertion.
