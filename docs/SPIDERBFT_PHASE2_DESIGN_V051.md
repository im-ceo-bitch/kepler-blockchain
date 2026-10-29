# SpiderBFT next protocol design: safety first (v0.5.1)

**Status: draft for formal review, not an implemented live protocol.** This text defines constraints for the next validator engine. It is not a proven specification. Do not use real funds, trust a received vote certificate as settlement, or expose local research peers publicly.

## Newly identified liveness blocker

`src/consensus.rs::VoteGuard::lock_height()` records the **first signed candidate hash at a height**, even when the vote is merely an early prevote with no >2/3 support. It refuses to sign any different candidate for that height in every later round. Consider four honest equal-weight validators: A,A,B,B sign round-zero prevotes during a message delay. Neither A nor B reaches three signatures; once connectivity recovers, none can switch candidates, and there is **no way to produce a quorum in any later round**. The existing timeout mechanism does not repair this. This counterexample is verified by `tools/bft_liveness_gate_v051.py`.

That lock currently prioritizes fail-closed safety over availability. **Do not remove the guard by itself.** A replacement requires an independently reviewed BFT voting, locking and view-change protocol. Removing persistence without the full rules risks double-signing and conflicting commits.

## Architecture for a genuinely distributed validator

1. **Protocol identity.** Every consensus message and certificate binds `chain_id`, genesis hash, validator-set hash, height, round, step, candidate hash, and signer. The node verifies these before any state change. Validator updates are activated only at well-defined committed boundaries; no ad-hoc set substitution.
2. **Proposal validity.** A candidate includes parent commitment and a deterministic state-transition result. Nodes validate the full candidate against the last *committed* state, not merely a local unfinalized chain. An invalid proposal must not influence signing.
3. **Explicit nil votes.** Timeouts or absent proposals may cause a signed NIL prevote/precommit. These must have their own canonical signing domain and cannot be misread as votes for a block hash.
4. **Round and step-scoped anti-equivocation.** One prevote and one precommit per `(height, round, step, signer)`, persisted before releasing the corresponding signature. Previous precommit locks and the best justified `valid_round` survive a crash. A past prevote with no quorum **must not permanently lock that height**.
5. **Lock/unlock rule.** Proposals carry verifiable justification from an earlier round where applicable. A signer may only depart from a persistent precommit lock if the **specified, authenticated** higher-round evidence permits it. A timeout certificate on its own is **not** an unlock proof. This precise proof rule must be finalized and model-checked before implementation.
6. **Independent pacemaker.** Each validator has its own event loop, bounded pending-message queues, timer and retry policy. It must work with independent processes and no operator/test coordinator. Timers affect only local scheduling, never block-state determinism. The protocol must remain safe across partitions and eventually make progress within stated partial-synchrony assumptions.
7. **BFT certificate versus finality.** A certificate is signed evidence. A ledger block becomes **final** only when the finalized protocol's complete commit predicate is met, the candidate and parent are independently validated, and the necessary commit evidence has been written durably. Existing `CandidateCertified` is not that predicate.
8. **Crash-safe ordering.** Persist signing intent and state transitions with atomic updates and fsync before emitting any signing or commit claim. Crash-replay may fail closed for uncertain signatures; it may never sign a conflicting vote to regain progress.
9. **Network protection.** Real validator transports require authenticated identity, peer allowlists/handshake, ingress rate limits, bounded frames, deadlines, replay protection, gossip deduplication, monitoring and independent secure validator keys. Localhost fixture keys must be replaced before public testing.
10. **Economics later, not accidentally.** The initial validator set may be fixed for Devnet only; production must specify stake changes, unbonding, penalties, slashing evidence, governance, fee budget and attack cost. A working BFT engine alone is not a secure monetary network.

## Proposed state machine — NOT YET CODE

| State | Accepted signed evidence | Persisted transition | Safety requirement |
|---|---|---|---|
| `AwaitProposal(r)` | leader proposal, prior-round justification or timeout | candidate ID + validation result | reject wrong leader/network/parent |
| `Prevote(r)` | independently checked candidate or NIL | `(height,r,prevote,hash_or_nil)` signing intent | never sign two distinct prevotes at same `(height,r)` |
| `Precommit(r)` | verified >2/3 prevote certificate OR nil certificate, per final protocol | lock/valid-round state + signed precommit intent | no conflicting precommit without valid proof |
| `NextRound(r+1)` | verified >2/3 timeout/round-change quorum | durable monotonic round, preserves safety lock | timeout **does not** unlock value |
| `Commit(h)` | protocol-legal matching precommit certificate and candidate | finality certificate + block + state atomically committed | no conflicting finalized block at same height |

These are **design requirements**. They are not a claim that the current Rust code implements the table. The precise round-change and unlock rules are a security-critical open design issue.

## Mandatory acceptance tests before any real Devnet finality

- Same-height conflicting finalization must be impossible in a bounded adversarial event schedule with <1/3 Byzantine voting power, **including across rounds and after restarts**.
- With four equal honest validators split 2/2 in *prevotes only*, a recovered network must eventually make progress (no permanent first-prevote locks).
- If >2/3 of votes justify a value, a later round must not silently substitute an inconsistent value; timeouts alone never unlock.
- Offline leader (one of four) eventually triggers valid proposal by next leader after network stabilization; two offline validators may halt progress but never create conflicting finality.
- Competing fork, delayed old-round message, duplicate signature, invalid validator-set hash, and fake quorum must not lead to a signed conflicting precommit.
- Kill and restart any validator after every WAL write boundary; compare recorded signing intents and finality certificates.
- Separate validator processes must run without Python orchestration except for fault injection. Protocol behavior must come from `spider-node` itself.
- `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo test --all-targets`, `cargo clippy --all-targets` pass; compile alone is not a security audit.
- Independent review of the safety and liveness proof, attack scenarios and state-machine implementation before any public funds.

## Scope of v0.5.1

This package adds an executable independent abstract checker, its `cargo test` wrapper, and this specification. **It does not modify existing Rust consensus/runtime modules and does not enable ledger finality**. The next engineering phase must implement an autonomous BFT state machine against the spec, in small buildable checkpoints, rather than grafting a timer onto the existing first-prevote lock.
