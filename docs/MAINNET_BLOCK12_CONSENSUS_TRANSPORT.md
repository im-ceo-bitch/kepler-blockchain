# Block 12.1 — M-01 round-zero transport candidate

Historical checkpoint. See `MAINNET_BLOCK12_ROUND_RECOVERY.md` for the consolidated follow-up and current limitations.

Status: local rehearsal only; not production consensus and not a release authorization.
Base: stage 11 baseline hotfix, reported successfully installed by the repository owner.

## Changes

- `secured_reactor::round_zero::Round` validates the candidate by full M-01 execution,
  then aggregates separately verified votes by signer, height, round and exact block.
  Duplicate votes never count twice. Both strictly >2/3 quorums are required.
- `Request`/`Reply`, `serve` and `request` provide one typed message exchange on
  loopback TCP. Frames carry M01R magic and a 32-bit big-endian size, max 2 MiB.
  Absolute read/write deadlines limit each frame. Rejected messages close the connection.
- `serve` calls only the existing durable SecuredReactor boundaries. It does not
  open a listener, start a daemon, create keys or expose the production Node/RPC.
- The existing native two-height recovery test now exercises real local TCP
  exchange on its second height with three of four voters, verifies vote replay,
  rejects wrong genesis/round/signatures, then delivers a certificate to all four
  reactors and compares their checkpoints. Separate frame rejection tests cover
  bad magic, zero size, oversized size, truncation and invalid JSON object.

## Safety boundaries

Loopback is not caller authentication. Use only an isolated local lab with disposable
keys and access-controlled directories. Signed votes/certificates are authenticated by
consensus primitives; TCP endpoint identities and checkpoint ACKs are not authenticated.
An ACK is not an independent recovery pin. A lost response does not prove a failed
operation; a committed certificate may have been written before the connection closed.
Do not use the transport as a production RPC or put it on a public interface.

No higher-round signing, automatic pacemaker, lock transfer, independent process
or multi-host orchestration is implemented here. A missing leader can still stall the
network. The draft security/reward policy remains unapproved for production.
The legacy Node, Devnet, monetary policy and activation guards are unchanged.
The journal remains bounded and requires an independently trusted checkpoint.

## Verification / next gates

Existing Python suites and historical baseline must pass. CI must format and run
`cargo check --all-targets`, `cargo test --all-targets`, `cargo clippy --all-targets`.
The new native tests are not locally executed (Rust toolchain unavailable).
Do not release SPD until a native build, multi-round safety/liveness, actual process
restart and partition tests, deterministic reward and staking policy, Root/Wallet
integration, permanent genesis and independent security review are complete.

Root's embedded Engine is intentionally not updated in this patch: synchronize from
the actual formatted, CI-verified Blockchain tree, then repin its snapshot and run
Root native checks. This prevents a pre-rustfmt source hash mismatch.
