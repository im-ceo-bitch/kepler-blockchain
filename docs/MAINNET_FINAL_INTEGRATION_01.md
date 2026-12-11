# M-01 final integration checkpoint 01 — BLOCKED

Status: research only; no production genesis, no live issuance. M-01 policy JSON unchanged.

## Implemented code

- `src/secured_replay.rs`: a separate certificate-verified state transition combining monetary transfers, stake locks, slashing evidence, Treasury approvals and an experimental annual payout. It checks both BFT quorums (static four equal-power members), proposal signature, parent, height, trusted time bound, transaction root and resulting state root. `candidate` and `check_proposal` do not mutate state; `commit` stages state and checks certificate before updating memory.
- New domain is derived from the verified manifest message, draft security policy and an explicit payout algorithm tag. Legacy replay/Devnet identifiers are not reused. The caller still has to verify the manifest possession proofs. The sidecar is bound via the block state-root commitment; serde JSON serialization is a rehearsal format, not an approved production wire codec.
- `monetary_engine`: accrue only the difference in authorized cumulative M-01 rewards. Paying a reward subtracts it from the existing segregated budget, not from account funds and not by a second mint. Supply cap, vesting and fee checks remain.
- `security_rehearsal`: draft payout to the sorted addresses of validators eligible (bonded above minimum and not unbonding) immediately before and after the boundary block. Equal integer split, deterministic remainder. New bonds in that block do not qualify; an unbond or below-minimum penalty in that block disqualifies. If nobody qualifies the annual budget stays in the pool and cannot be retroactively paid by this algorithm. No payout between annual boundaries; no missed-year catch-up. Credits happen after the transfers, penalties and stake actions. Existing fee policy unchanged.

## Deliberate limitations

Annual-boundary timing, eligibility, equal division and retained-budget behavior are proposed implementation choices, NOT approved production tokenomics. They do not measure uptime/participation across the whole year and do not stop last-minute bonding. Static membership is not a staking-elected validator set. A slashed validator may still participate in this static certificate set. Genesis liquidity, bonding, slashing, Treasury parameters, validator admission/replacement and a production time rule still require approval. M-01 maximum, reserve, annual budget, allocation percentages and fee split remain unchanged.

The active `bft_reactor::Reactor`, `CertifiedNode`, safe signer, RPC and persistence still use the old ledger. The new adapter is not called by them, supports round zero only, and commits in memory; it cannot safely operate as a live consensus backend. Existing monetary-only journal cannot persist the new sidecar. Next: durable secured certificate journal/replay and pre-vote/commit integration with safe signer, view-change, authenticated time, networking, runtime and Wallet/Root. Keep the production guard in place. Root's embedded engine remains Devnet-only; do not replace it wholesale with the divergent Blockchain engine.

## Verification

Independent Python oracle tests cover exact annual budget across 15 years, same-boundary replay, new/unbonded recipients, no-retroactive payout and invalid state. Rust tests for reward conservation/repeat and actual BFT certificate + Treasury sidecar tamper/short quorum are present but not executed here; cargo/rustc unavailable. No assertion of native compilation or live finality.
