# Spyder Identity Protocol 1.0 — Block 02: Decentralized Identity Registry

## Status and scope

Research state machine, not yet connected to SpiderBFT or live RPC. Block 01 envelope,
Wallet v1 ID derivation and financial state machine are unchanged. Registration,
enrollment, revocation and controller rotation are nonfinancial and require no SPD,
fee, gas, funding or financial account. Unlock is not a registry operation.

## Integration API

`identity::registry::IdentityRegistry::new(chain_id, genesis_hash, activation_anchor)`
creates empty state at a host-selected anchor. `apply_height(height, &[SignedOperation])`
requires exactly the next height, including empty batches. Apply operations in agreed
order; all changes are staged and published only if every operation passes. The host
must never choose a height or order based on local wall time. Block 04 will define
activation height, agreed ordering and certified persistence. No caller should treat
an in-memory receipt as network finality.

`identity(id)` and `active_device(id, key)` are read-only lookups. A registered record
contains current controller, next sequence, registration height, retired controllers,
and device role/enrollment/revocation height. Root ID is immutable. Rotation requires
root signature and possession proof from new controller; old controller loses
management privileges. Rotation does not automatically revoke already-enrolled devices.
No historical controller or device key can be reused in any identity or role in this
registry. A revoked device needs a fresh key to enroll again. A device key does not
have controller privileges. Block 03 will specify secure pairing and recovery.

## Commitment

SHA-256 of `SPIDER/IDENTITY/STATE/V1\0`, version (u8), chain ID and genesis hex
(length-prefixed ASCII strings), height and identity count (u64 big endian), followed
by records ordered by lowercase ASCII hex ID. For each record: ID, controller (strings),
next sequence, registered height, retired-controller count, sorted retired-controller
strings, device count. For each device in sorted order: key string, role code (wallet=1,
kelvin=2, os=3), enrollment height, revocation-present flag (u8) and optional revocation
height (u64). String lengths are u32 big endian. Empty heights change the root.
This is a full-state commitment, not a Merkle tree or compact inclusion proof. Block 05
must define a proof format and Block 04 must commit it under consensus before reliance.

## Checkpoints

`save_checkpoint(directory)` writes a canonical JSON snapshot with an exclusive staging
file, syncs it, atomically publishes with a no-overwrite hard link, and syncs the directory.
Use an existing trusted local directory and a single writer on a filesystem supporting
hard links and directory fsync. The caller must stop on I/O errors; if publication was
interrupted, inspect both staging and final files before retrying. Do not acknowledge
network finality based on this standalone helper. Checkpoints are immutable by height;
no automatic pruning or selection of the latest file.

`load_checkpoint(directory, chain, genesis, height, expected_root)` requires an
independently trusted height and root, not a root read from the same untrusted file.
`from_snapshot` rejects mismatched network/height/root, noncanonical JSON, duplicate
entries, invalid keys, sequence inconsistencies, oversized state and invalid dates.
This detects corruption and rollback relative to the trusted checkpoint, not when the
caller supplies a stale or attacker-chosen trust anchor. Future Block 04 must source
trusted commitments from certified chain state and make financial/identity durability
atomic at the host level. Current snapshot format is research-only.

## Resource limits and known limitations

- 1024 identities per registry; 64 mutations per height.
- 32 lifetime device keys and 16 lifetime controllers per identity, including retired keys.
- 4096 bytes per envelope; 16 MiB per canonical snapshot.
- Bounds are temporary devnet constants, not mainnet capacity targets. They limit storage
  and computation, not distributed Sybil abuse. An attacker controlling a controller can
  exhaust its identity's device slots. Block 03/04 must specify safe recovery, quotas,
  admission and retention without reactivating revoked keys or adding monetary fees.
- Full-state clones, validation and hashing are deliberately simple, bounded research
  implementations; not suitable for production-scale state. Public device keys can
  correlate accounts/devices; Block 03/05 must review privacy and scoped credentials.
- Immutable recovery ID means compromise of root is not repaired by controller rotation.
  No new account recovery mechanism, hardware keystore, or live registration yet.

## Verification

`python3 tools/identity_v1_reference.py` checks Block 01 signatures and Wallet profile.
`python3 tools/identity_state_v1_reference.py` checks independent state commitments and
signatures (five roots, four transitions). Public deterministic test keys are not real
credentials. `cargo test --test identity_block02` covers lifecycle, independent state
vectors, atomic rollback, height and batch bounds, revoked/retired key rejection,
independent ordering, cross-identity key reuse, snapshot corruption and durable reload.
Rust toolchain is absent in the packaging environment; Rust tests and compilation have
NOT been executed. The existing ZIP installer runs format/check/test/clippy before
installing. No live devnet writes or consensus changes have been attempted.
