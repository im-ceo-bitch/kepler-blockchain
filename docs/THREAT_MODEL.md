# Spider Security Threat Model — Initial Draft

**Security status:** exploratory, not audited. Not for real assets.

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
- **Persistent storage:** all data is in memory; process restarts lose local state.
- **Private key theft:** fixed sample private keys are public; no encrypted key store or hardware wallet integration.
- **Denial of service:** no authenticated peers, network traffic limits, mempool quotas, or gas scheduling beyond fixed transfer cost.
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
