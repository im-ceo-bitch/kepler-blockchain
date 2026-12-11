# Internal Mainnet — Block 02 security checkpoint

**RESEARCH ONLY — NOT FOR DEPLOYMENT, NO REAL SPD ISSUANCE.** Cumulative over Block 02 start. Approved M-01 monetary constants are unchanged. No live keys, balances or network have been changed.

## Implemented in isolated native security rehearsal

- Explicit draft policy binds the initial monetary root, chain ID, pinned genesis hash, static four-validator set, minimum bond, unbond delay, slash basis points and sorted independent Treasury approvers. No production defaults. All stake commands carry Ed25519 signatures over policy hash, exact height, per-signer nonce and operation. At most one command per validator per transition.
- Bond locks existing spendable SPD (in-place lock; no issuance or second balance). Transfers check the lock per debit, including gas. RequestUnbond makes validator ineligible in the model; release requires a subsequent signed command at or after the configured height. Released funds become transferable from the next block. Full bond only; no partial/top-up/delegation yet.
- Slash only authenticated same-slot conflicts from the fixed pinned validator set, after the bond height and before the applying height. During unbond, evidence may be included through the release height; penalties precede release. Offence IDs deduplicate per slot. The draft penalty is rounded upward to an atomic unit, computed against remaining bond and credited to the security allocation (not burned). All failed transitions roll back. The selected destination and penalty parameters are **not approved production policy**.
- Treasury spending requires the existing owner-signed transfer AND a configurable quorum (at least two) of independent approvers outside the genesis role/validator keys. Approval signatures bind the policy and exact signed transaction ID (including amount, fee, nonce, recipient, expiry); duplicates or unknown signers fail. This is a draft co-authorization mechanism, not a threshold wallet, key recovery or signer rotation protocol. Actual Treasury custody is unchanged.
- State commitment includes monetary root, policy hash, bonds, stake nonces and offence IDs. Legacy M-01 replay/journal remain byte compatible and do not use the new commitment. The security model is not exported over RPC and does not write any production state. No effect on actual BFT voting power or quorum.

## Verification

83 Blockchain Python tests (62 testnet, 15 gateway, 6 research) and 60 Root Engine testnet tests passed. Ten new independent oracle tests per repository cover bond locking, unbond timing, evidence ordering, duplicate punishment, rollback, replay, policy binding and Treasury signature quorum. Five native tests per repository were added but not executed: cargo/rustc unavailable. No Xcode build, independent audit, multi-node consensus test or real issuance.

## Required to close Block 02 and Block 01

- Approve actual stake amount, initial distribution to validators, minimum liquidity, unbond window, evidence age and admission rules, penalty fraction and destination, Treasury custody/quorum/rotation/recovery. The draft uses fixed four-validator membership; it does not eject or replace validators. The offence set has no production persistence/pruning. Consensus signing keys also authorize stake commands in this draft; a separate bonded withdrawal key and rotation protocol are needed.
- Integrate the security state and actual reward distribution with BFT proposal verification, all rounds, finalization, durable storage, snapshots and crash recovery. The existing isolated monetary replay/journal is not a production database, and the old ledger does not enforce these new rules. Prevent bypass through any legacy entry point; keep permanent SPD domains rejected there. Account for clock, long downtime, validator eligibility and liveness with safe reconfiguration.
- Execute Rust build/test, end-to-end adversarial native test suite, multi-process fault/restart tests and independent audit. Keep Mainnet activation blocked. No production-ready claim.
