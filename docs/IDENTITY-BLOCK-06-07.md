# Spyder Identity Protocol 1.0 — Blocks 06–07, research candidate

The entire identity layer remains nonfinancial: no SPD balance, gas, fee,
transfer, faucet, or login transaction. Existing `spider-devnet-1` remains V1.
The new lab chain is `spider-identity-devnet-1`, with zero initial SPD supply.
Do not upgrade production or existing validator databases with this experimental chain.

## Block 06
The Root OS Lab update uses the matching source implementation vendored as
`OSLab/identity-protocol` (the original `Engine` stays unchanged). Root uses QML,
C++ and Rust, not a new SwiftUI identity UI. It locally creates a Wallet-v1 ID,
independent random controller/device keys, and stores the credential in the
existing device-passcode-protected Keychain. The root seed is not stored. The
first registration and recovery require entering the test recovery phrase locally.
A pending operation is persisted before submit, and a 202 is NEVER finality.

Root can verify contiguous BFT certificates against independently supplied
`network.json`, verify full snapshot commitments, save a protected checkpoint,
resume in batches of up to 128 certificates, enroll, approve signed pairing
requests, revoke and recover. Standard permits explicit networking; Sovereign
blocks Lab network calls, not iOS hardware or other apps. A stale authenticated
snapshot is not proof of live revocation status. No real wallet phrases in the lab.

Spider Pass adapter: sign a bounded, nonfinancial device-enrollment request with
its existing personal device key; manual JSON transfer and out-of-band comparison
of full device/controller keys and trusted genesis. It is not itself a finality
verifier. Shared SpyderCore API supports both Wallet and Kelvin roles. No actual
standalone Kelvin or Spyder OS source was supplied, so their application/system
integrations and service session endpoints are outstanding. No QR scanner was
added to Root. Recovery revokes old devices; it does not recover deleted data.

## Block 07 — new gates
- Ingress permits at most eight pending registrations, leaving capacity for
  existing-account operations; no change to block consensus limits. It does NOT
  solve distributed Sybil attacks or global registry exhaustion (1024 identities).
- Dedicated local gateway accepts only identity routes, bounds POST body and
  responses, checks bearer token, limits read/write rates, does not log requests.
  No public listeners, wallet routes, or automatic TLS certificate provisioning.
- Tests cover new registration admission, checkpoint resume and replay rejection;
  Root Rust test executes signed registration and enrollment in a synthetic BFT
  fixture; Wallet unit vector validates the proof format.
- Operator must use a trusted TLS proxy/VPN for physical-device testing. The
  loopback gateway is not intended for unrestricted Internet exposure.

## Reproducible lab deployment (new, empty directory only)
```
cargo fmt --all
cargo test --all-targets
cargo build --release --bin spider-validator
python3 testnet/identity_lab.py init /absolute/new/identity-lab
python3 testnet/identity_lab.py run /absolute/new/identity-lab
```
Install Python cryptography beforehand. The supervisor runs four validators
and an authenticated loopback gateway at default 29330 (read 29320, write 29310).
Use the operator-generated `network.json` from a trusted source, not gateway
metadata. `private/gateway.token` is confidential. Do not copy `private/` or
validator keys to a phone. Terminate TLS separately and restrict access to lab
operators; do not expose validator ports. On Root, sync certified state, register,
sync, enroll, sync until active; pairing is a separate flow. If the chain grows
faster than a batch, repeat sync. No auto-signing or automatic recovery on failure.

## Acceptance, not claimed complete
Required before any production use: successful Rust CI and Mac Qt/iOS build;
real four-validator register/enroll/revoke/recovery with 0 SPD; prove snapshot
rollback and tamper rejection on-device; device migration and Keychain failure
checks; hostile-network tests, spam/exhaustion and performance; audited secure
storage, compact proof and freshness policy, independent security review,
coordinated activation/migration plan and tested recovery for validator faults.
Existing SpiderBFT is research code, not a formally verified production consensus.
