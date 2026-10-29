# Spider Security Threat Model — Initial Draft

**Security status:** exploratory, not audited. Not for real assets. v0.2 stores blocks on disk and provides loopback RPC, but has NO P2P or finality.

## In scope today

| Threat | Prototype control | What remains |
|---|---|---|
| Forged transfer | Ed25519 strict signature verification + sender/key binding | Wallet secure key storage, formal test vectors |
| Replay | Chain ID, transaction nonce, expiry | Network mempool deduplication and forks |
| Asset inflation via genesis | Asset totals cross-checked against allocations | Governance of future token issuance |
| Overflow/underflow | `u64` checked arithmetic and atomic transition | Fuzzing, bounded allocations, memory profiling |
| Corrupted block | Previous hash, transaction tree and post-state commitment verification | BFT quorum signatures, history sync and fork-choice |
| Fee taken from recipient | Fees charged separately from sender's SPD | Dynamic fee market and price-feed security |
| Unknown 'USDT' impersonation | Unknown assets rejected | Trusted registry / legitimate issuer support |

## Not protected today

- **Consensus failure:** no SpiderBFT exists. There is no distributed finality or byzantine quorum.
- **Storage:** v0.2 replays durable local block files, but has no audited transactional DB, no snapshots, no backup strategy, and no full disk-fault tests.
- **Private key theft:** fixed sample private keys are public; no encrypted key store or hardware wallet integration.
- **Denial of service:** RPC is loopback-only with bounded bodies and a 128-transfer queue, but no public-safe authentication, rate limits, peer validation, or network consensus.
- **Double sign / validator compromise:** not applicable until validators are implemented; must add slashing-protection database.
- **Time/rollback attacks:** caller-supplied timestamps, no trusted block-clock/fork-choice.
- **Supply and economics:** no real token issuance, governance, security budget or staking economics.
- **State proof compatibility:** state commitments are single hashes, not proof-capable Merkle trees.
- **Smart contract exploits:** no VM exists, must be fuzzed and audited before deployment.

## Mainnet exit gates

1. Formal, reviewable SpiderBFT safety and liveness specification; independent implementation review.
2. Independent security audit of protocol and VM, full patch validation and adversarial testnet.
3. Crash-safe storage, replay tests, redundant RPC, state proofs, and disaster recovery.
4. Wallet cryptography audit, account recovery design, hardware support, and secure transaction review UX.
5. Economic stress tests: fee volume, SPD volatility, validator concentration, incentives, attack economics.
6. External asset issuer and legal/regulatory checks prior to supporting genuine USDT or fiat redemption.

## v0.4.4: durable research round orchestration

- Threat: duplicated writers to one BFT receive journal. Mitigation: a
  create-new single-owner `.roundbook.lock` lease and fail-closed startup.
  After a hard crash the lease remains; only an operator who has confirmed
  no surviving writer may manually clear it. It is not a production OS lock.
- Threat: a stale or forged next-round proposal after an already witnessed
  >2/3 prevote quorum. Mitigation: cross-round candidate hash pinning and
  signed timeout-certificate verification before proceeding ONE round.
- Threat: deleting a recent round journal to roll back local research state.
  Mitigation: monotonic `head.checkpoint` and contiguous `round-*.wal` names.
  These measures detect accidental corruption, not an attacker who can edit
  *both* checkpoint and data or control the host OS.
- Threat: crash after journal entry creation but before directory metadata
  becomes durable. Mitigation: file and parent directory sync on Linux.
- Threat: concurrent/local adversarial network input. Mitigation: loopback-only
  bounded frames with explicit chain, genesis, validator set, height, round,
  signed proposals and votes. This is NOT production transport security.
- Known unsolved risks: honest-signature liveness deadlock from the conservative
  per-height lock; unproved BFT safety under asynchronous network conditions,
  missing nil votes and standardized unlock proofs, stalled network progress,
  independent validator key custody and production disk locking.
