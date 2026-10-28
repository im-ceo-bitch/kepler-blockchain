# SpiderBFT — Design Requirements (NOT IMPLEMENTED)

**Status: open research design, not a working consensus algorithm.**

Spider's intended consensus is a Spider-owned Byzantine-fault-tolerant proof-of-stake protocol. It is **not** CometBFT and there is no imported consensus engine. Do not deploy real validators on the expectation that the current Rust ledger already provides finality.

## Required behavior

1. Nodes deterministically execute the same ordered signed transactions and compute the same state commitment.
2. Block proposer rotates by a verifiable schedule determined by the previous finalized state.
3. Each epoch has an unambiguous validator set, stake-weight table and activation delay.
4. A block is not finalized without a valid >2/3 quorum certificate of voting power.
5. Locking, view changes and justification rules must rule out conflicting finality under the documented threat assumptions.
6. Signatures must include chain ID, height, round, vote step and block hash for replay separation.
7. Persist signed-vote metadata **before** signing to prevent accidental double voting after crashes.
8. Define timeout behavior under partial synchrony, bounded peer messages and resynchronization from checkpoints.
9. Invalid proposer, equivocation, forged commit, out-of-date validator set and byzantine message handling must be tested.
10. Stake withdrawal and slashing evidence windows must be coordinated with consensus finality.

## Minimum safe assumptions

- **Safety** aims to tolerate less than one-third adversarial voting power, under a precise network and cryptographic model.
- **Liveness** requires eventual message delivery/partial synchrony and a sufficient proportion of responsive honest validators.
- Safety and liveness claims require rigorous review, property-based/model testing, and independent auditing; implementation alone is not proof.

## Design not yet selected

- Whether to use 2-phase or 3-phase voting, pacemaker and leader election, quorum certificate encoding, validator reconfiguration, fork recovery, and data availability.
- Explicit integer stake weight formulas, bounded arithmetic, key separation and stable validator IDs.

**Development gate:** do not integrate this protocol into public-asset handling before model checking and independent review.
