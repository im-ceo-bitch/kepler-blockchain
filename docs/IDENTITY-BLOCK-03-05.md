# Spyder Identity Protocol 1.0 — cumulative blocks 01–05

**Status: source candidate, research only.** This overlay must pass the existing
ZIP installer's real Rust build/test/lint gate. No live deployment or iOS build
was performed. Do not replace running validator binaries with this patch.

## 03 — Device Trust & Recovery

`identity/device.rs` provides local registration, enrollment payload, QR-safe
public `PairingRequest`, proof of possession, controller approval, single-device
revocation and recovery. QR is a transport, not an authentication factor: the
new device must verify the intended network/account/role; the owner must compare
the new device fingerprint through a trusted channel and approve locally.
No mnemonic or private key is included in QR, RPC, or on-chain data.

The existing BIP-39/HKDF Wallet v1 derivation is preserved (see Block 01).
The blockchain helper takes a locally derived Ed25519 signing key. It does not
implement a new mnemonic parser, hardware key store or local PIN UI; these
remain client-side work in Block 06.

New `recovery_reset` operation, canonical tag 5: root signs the new controller,
new controller proves possession, and the state machine atomically rotates the
controller and revokes every currently active device. It consumes a sequence
increment of 1 + count(newly revoked devices), maintaining Block 02's canonical
state sequence invariant. No partial recovery batch can be selectively included.
Previously signed operations from retired controller keys are invalid. If a
concurrent operation changes the sequence, recovery must be rebuilt against
fresh authenticated state. Recovery cannot restore a lost root key or protect
against an attacker who possesses that root. Lifetime key quotas still apply.

## 04 — SpiderBFT consensus integration

**Activation decision:** use a fresh opt-in chain `spider-identity-devnet-1`.
The existing `spider-devnet-1` keeps its old block format, hashes, financial
rules, balances and history; it rejects nonempty identity operations. There is
no live height-activation/migration of the old chain. That requires explicit
operator review, migration spec and coordinated validator upgrade.

On the opt-in chain, every block from height 1 must carry `identity`:

- `operations`: ordered, bounded signed identity envelopes, independent of `transactions`.
- `operations_root`: SHA-256 of domain `SPIDER/IDENTITY/BLOCK-OPS/V1\0`, count
  and length-prefixed canonical operation IDs in order.
- `state_root`: existing Block 02 canonical identity-state commitment after
  executing the height, including empty heights.

`SPIDER/BLOCK/V2\0` commits the same financial header fields as V1 plus the
identity operation root and identity state root. V1 unchanged when `identity`
is absent. The ledger stages both state machines; invalid operations, roots or
missing/extra identity sections reject the whole block. Identity does not call
`apply_transfer` or modify accounts/fees/financial nonce. Both states advance
through the same existing BFT proposal, quorum verification and journal replay.
The identity cache is derived from authenticated history; direct deserialization
of an active Ledger cannot bypass the requirement for a reconstructed cache.

The certified node/reactor maintains a separate bounded pending queue. Loopback
submission and private-validator relay use a separate signed operation frame.
Pending queues are memory-only, clear on any certified block, and may be lost
on restart or excluded by a different proposer; clients must retry against
fresh state. 202 means queued, never registered/finalized. Neither admission
nor block inclusion charges SPD or requires a wallet balance. Existing BFT is
research code: this is not a claim of formally proved BFT safety or liveness.

Current bounds inherited from Block 02: 1,024 IDs, 64 identity ops per height,
32 lifetime device keys and 16 lifetime controllers per identity, 4 KiB per
operation, 16 MiB snapshot. These are devnet limits, not adequate public-network
anti-Sybil protection; no fee-based anti-spam has been introduced. An exhausted
lifetime device quota can impede new enrollment, including after recovery.

## 05 — Authentication & Light Client

`identity/light.rs` verifies a pinned static validator-set hash and genesis,
contiguous height/parent/hash, proposal signature, signed timeouts, >2/3 weighted
prevote and precommit certificates, and identity operations commitment. The
client does not execute the financial ledger. It verifies the entire canonical
identity snapshot against a certified state root; this authenticates membership
or absence but is **not a compact Merkle proof**. Existing BFT safety assumptions
still apply. A peer may withhold newer evidence; trusted checkpoint persistence
and online freshness policies are required before authorizing remote sessions.
No automatic trusted checkpoint storage or mobile transport is included here.

`identity/auth.rs` supplies a single-use in-memory verifier challenge with 32-byte
OS-CSPRNG nonce, intended chain/genesis, identity, device role, audience, time
window (maximum 120 seconds), minimum certified height and domain-separated
Ed25519 proof. The verifier checks active device status in a fresh trusted
registry. The challenge object is consumed on verification even on failure;
the host must generate unique nonces, use a trusted clock, enforce freshness,
obtain local owner authentication before signing, and discard pending challenges
on restart. No login event, nonce or PIN is published on-chain. Offline device
unlock remains a local OS function, not a network authentication guarantee.

### Local RPC contracts

All exposed endpoints remain loopback-only; no public gateway is modified.

| Method | Path | Response |
|---|---|---|
| POST | `/v1/identity/operations` | SignedOperation; 202 local queue acceptance, fee_spd=0 |
| GET | `/v1/identity/records/<id>` | Certified journal record; independent proof still required |
| GET | `/v1/identity/evidence/<height>` | Existing signed FinalityEvidence bundle |
| GET | `/v1/identity/snapshot` | Latest canonical snapshot string, height/root; authenticate with LightClient |

Client decodes the `snapshot` string to UTF-8 bytes, not reserialized JSON.
If the snapshot is ahead of its verified tip, fetch missing evidence and retry.
The RPC server does not host a remote login/session service; use the challenge
library at a trusted application boundary in Block 06. Full snapshots expose
public identity/device linkages and are bandwidth-heavy. No private data in
registry; do not treat the public registry as anonymous.

## Local verification and test lab

```sh
python3 tools/block1_core_gate.py
python3 tools/identity_v1_reference.py
python3 tools/identity_state_v1_reference.py
python3 tools/identity_305_reference.py
cargo fmt --all
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
cargo build --bin spider-validator
python3 testnet/identity_lab.py init /tmp/spyder-identity-lab
```

Start four validators in separate terminals, `i=0,1,2,3` respectively:

```sh
target/debug/spider-validator /tmp/spyder-identity-lab/private/validator-$i.json
```

From a fifth terminal:

```sh
python3 testnet/identity_lab.py register /tmp/spyder-identity-lab --node 0
```

The helper generates only synthetic local test keys (mode 0600), zero SPD
supply, and distinct loopback ports. It prints queue acceptance, not verified
finality. The Rust integration suite tests certified inclusion, quorum failure,
replay, snapshot authentication, session proof, atomic revocation/recovery,
V1 legacy behavior, and four independent reactor instances. The tests are
written but not executed in the authoring environment (no Rust toolchain).
The actual four-process run is not verified here.

## CI baseline correction

The original `tools/block1_release_gate.py` rejected new Identity test/reference
files as unexpected, so Block 01/02 overlays alone could fail installation.
The unchanged original `docs/BLOCK_01_SHA256.txt` is retained as history.
`docs/IDENTITY-LEGACY-SHA256.txt` retains 48 exact original digests; only the
three explicitly evolved entries (block.rs, ledger.rs and the gate itself) are
removed from the frozen scope. New exact owned paths are checked for presence
and regular-file status; Rust tests/Clippy gate evolving code after rustfmt.
No blanket bypass, no change to the financial golden vector, no change to CI
workflow, Cargo.toml, Cargo.lock or transfer signing. Python release gate and
all three independent cryptographic/reference scripts passed locally.

## Next: Block 06 / 07

Root OS Lab, Wallet, Kelvin and actual Spyder OS still need integration with the
new APIs, client-side mnemonic handling, authenticated local storage, trusted
checkpoint persistence, trusted pairing UI, removal of the experimental SPD
anchor, mode enforcement, public gateway and end-to-end tests. Network migration,
robust anti-spam, scalable privacy-preserving proofs, audit and real-device
acceptance remain blockers to production. No real network keys are distributed.
