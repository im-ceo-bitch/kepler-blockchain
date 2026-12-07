# Spyder Identity Protocol 1.0 — Block 01 / review candidate

Status: independent Rust foundation only. Not enabled in the ledger, mempool,
RPC, block format, validator consensus or live devnet. No migration or restart
required by this patch. Existing financial protocol v0.5.2 is unchanged.

## Scope and security boundaries

- All identity operations are non-financial. No amount, asset, gas, fee, SPD
  balance or transfer nonce. The independent sequence is an identity state
  revision, not a financial account nonce.
- Registration, device enrollment/revocation and controller rotation will be
  consensus mutations in later blocks. IdentityVerify, IdentityProof,
  SessionAuthenticate and DeviceUnlock are not ledger mutations; no per-login
  consensus request, fee or balance requirement. Authentication and proof query
  implementations belong to Block 05. DeviceUnlock is local to the OS.
- Nodes receive public keys, signatures and protocol metadata only. They never
  derive, generate, receive or store a user's mnemonic, private keys or PIN.
- `verify_crypto` checks the envelope only. `verify` additionally checks a trusted
  context; neither stores or modifies state. Calling either twice will succeed
  twice with the same unchanged context. Never treat this as finalized identity
  registration, device enrollment, or authorization of a session.

## Existing Wallet compatibility profile (verified against supplied Wallet)

Source: `Packages/SpyderCore/Sources/SpyderCore/Identity.swift`, `PersonalIdentity`.
The client canonicalizes to 24 lower-case English BIP-39 words with a single
ASCII space between words and validates the checksum; it uses UTF-8 mnemonic
text directly as HKDF-SHA256 input (NOT the BIP-39 PBKDF2 seed). Salt is
`com.spyder.wallet.root.v1`, info `identity-signing.v1`, output 32 bytes used as
Ed25519 signing seed. The identity ID is the lower-case hex raw 32-byte public
key, not a hash, financial address, or device key. This preserves the existing
Wallet profile, not a new derivation scheme. No BIP-39 passphrase in this profile.
Wallet's other recovery domains (`vault-recovery.v1`, `kelvin-memory-recovery.v1`)
remain distinct. The root is recovery authority; client should avoid persisting
it for everyday use. The controller and device keys should be independently
created with a platform CSPRNG, not taken from the financial signer. The protocol
can enforce distinct keys within an identity but cannot prove how arbitrary
clients generated them or globally detect reuse as a financial key. Existing
Wallet device certificates are offline proofs in a different signature domain;
they are not on-chain enrollment operations and are not automatically accepted.

Public non-secret mnemonic vector: `abandon` repeated 23 times followed by `art`.
Expected identity ID:
`36a9900ad2acddb5903c2974e3656f042cc524e85b7830e4d8fb006ec19303e1`.
The fixture uses fixed TEST controller/device keys and a synthetic genesis hash.
NEVER use these fixtures on a real account. Production key generation and
secure storage remain client-side responsibilities (Block 03/06).

## Authorization matrix (Block 01 candidate)

| Operation | Author | Additional proof | State requirement |
|---|---|---|---|
| identity_register | recovery root (= ID) | new controller | absent, sequence 0 |
| device_enroll | current controller or root | new device | present, exact next sequence |
| device_revoke | current controller or root | none | present, exact next sequence |
| key_rotation | recovery root only | replacement controller | present, exact next sequence |

Controller and device keys must differ from recovery root; devices cannot
be the current controller. Rotation changes controller, not the immutable ID
root. Loss or compromise of the root itself is not fixed by controller rotation;
root migration/recovery policy is not specified yet. Device uniqueness,
revocation history, delegated pairing, role restrictions and device limits
must be enforced by Block 02/03. Proposed conservative recovery rule: a
controller rotation invalidates prior device authorizations atomically unless
later explicitly re-enrolled; not implemented by this block. Confirm this UX
before production. No claim of hardware key isolation or proof of real-world identity.

## Wire format (review candidate, not frozen)

Strict JSON envelope: `payload`, `signature`, `key_proof` (optional/null only on
revoke; other operations require it). Unknown fields rejected. Wire limit 4096
bytes, chain ID 1–64 ASCII letters/digits/dot/underscore/hyphen, canonical
lower-case hex keys/hash (64 chars), signatures (128 chars). Ed25519 strict
verification using existing `crypto::verify`; weak public keys rejected.
Version 1; sequence u64, max reserved; validity inclusive, `valid_until -
valid_from <= 256` block heights; actual height is trusted execution height.
JSON field order/whitespace do not affect signatures. Consensus must bind the
real genesis hash from configuration and not trust caller-supplied contexts.

Canonical preimage (no JSON bytes):

```
ASCII "SPIDER/IDENTITY/OP/V1\0"
u8 version
u32be chain_id length | ASCII chain_id
32 raw bytes genesis_hash
32 raw bytes identity_id
u64be sequence | u64be valid_from | u64be valid_until
32 raw bytes author_key
u8 tag | 32 raw bytes operation-specific key | [u8 role for enrollment]
```
Tags: register=1, enroll=2, revoke=3, rotation=4. Role codes: wallet=1,
kelvin=2, os=3 (new protocol namespace). Author signs this preimage.
Possession proof signs `SPIDER/IDENTITY/KEY-PROOF/V1\0` followed by
u32be length + preimage. Operation ID is lower-case SHA-256 hex of
`SPIDER/IDENTITY/OP-ID/V1\0` + u32be length + preimage + raw author signature +
u8 presence marker (0/1) + raw proof if present. It is NOT a financial txid.

## Replay, spam and privacy

Network/genesis/operation/sequence/validity/role are signature-bound. Registry
must atomically consume the expected sequence in consensus, never reuse a
sequence for an identity, and reject duplicate or revoked device enrollments.
Mempool must not assume a successful validation against a stale snapshot is
final. Rate limiting alone is not sufficient against Sybil attacks; bounded
free admission, per-block quota and fairness will be designed in Block 04.
The public register and device keys may enable linkability; no IMEI, names,
email, PIN or login history. Client/service privacy and selective disclosures
are later design tasks. Free user-facing operations still cost node resources.

## Verify and install

Patch installer: `.github/workflows/spider-upgrade.yml` expects exactly
`spider-update.zip` at repository root on `main`, overlays an isolated candidate,
formats, runs cargo check/test/clippy, and commits only on success. No workflow
files in archive. Existing source files changed only by exporting `identity`
from `src/lib.rs`; no new Cargo dependencies or lockfile changes.

```
python3 tools/identity_v1_reference.py  # optional independent test, cryptography installed
cargo test --test identity_block01
cargo fmt --all
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
```

Independent Python vector generation and comparison: passed (Wallet ID,
4 operation signatures, 3 proof signatures, 4 mutation rejection checks).
Rust integration tests supplied: 5 test functions, covering positive vectors,
network/revision/height binding, tampering and possession, unauthorized signers,
wire limits and unknown financial fields. Rust toolchain unavailable in artifact
creation environment; these tests and existing Rust CI have not been run there.
Installer must pass them before main changes. No live network calls performed.

Next: Block 02 deterministic registry, replay consumption, state root, persistence
and atomic application. Block 03 device lifecycle; Block 04 consensus activation
and coordinated upgrade; Block 05 proofs/authentication; Block 06 clients;
Block 07 full acceptance. Previous Root experimental SPD anchor remains untouched
in its separate repo and must not be used as the final identity protocol.
