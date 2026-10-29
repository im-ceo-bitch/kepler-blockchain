# Spider Chain v0.4.4 — Conservative round safety and recovery

**Research-only; no live finality.** This milestone improves the safety boundary of
SpiderBFT's localhost research tools. It is **not** a proven BFT protocol.

## Added

- `bft_roundbook.rs`: sequential, authenticated, crash-replayed research rounds
  at one ledger height. The next round is permitted ONLY after an authenticated
  >2/3 signed timeout certificate from the preceding round. No round skipping.
- A quorum (>2/3 voting power) of signed prevotes pins the candidate hash for
  subsequent rounds. A rotated leader cannot introduce a different block
  after that evidence. This lock deliberately reduces liveness; it is **not**
  the final cross-round BFT lock/unlock algorithm.
- A monotonic `head.checkpoint` checkpoint and sync-to-disk journal entries reject
  silent removal of the most recent round; incomplete checkpoint updates fail
  closed until inspected. This is local corruption resistance, not security
  against administrators or attackers with filesystem access.
- A create-new `.roundbook.lock` ensures one cooperating local writer. It is
  synchronized to disk. Forced termination leaves a stale lease. **Never**
  automatically delete it: first verify the old writer has stopped, inspect
  its journals, then perform manual recovery. Reboot is not automatically
  successful after a hard process crash by design.
- Research journal creation now synchronizes the containing directory and
  rejects symlink-backed journal files before opening existing data.
- Added a localhost-only TCP entry point to send signed research messages
  to the round book, with journal persistence before acknowledgements.
- Added tests for quorum progression, crash replay after a clean restart,
  cross-round candidate conflicts, stale and concurrent leases, missing or
  damaged journals, foreign validator sets, loopback message persistence,
  and exhaustive 4-validator quorum intersection.

## Important non-goals

No chain finalization, no distributed live BFT pacemaker, no asynchronous
message buffers, no adversarial proof of safety or liveness, no byzantine
network transport, no protocol upgrade governance, and no monetary safety.
The node RPC and transaction engine are still devnet-only. In particular,
USDT is not supported on Spider Chain and `tUSD` has no backing.

## Guarantees and limitations

The code conservatively refuses to progress on missing history, expired
research round caps, inconsistent state, invalid signatures, or a stale lease.
It does *not* make conflicting network quorums impossible without a full
proved protocol. The artificial per-height signing lock has a severe liveness
tradeoff: validators may become unable to vote for a new candidate at the
same height even after a leader timeout. This requires redesign and formal
review before a real-world validator launch.

## Testing on GitHub

The permanent `spider-upgrade.yml` verifies formatting, Cargo checks, test
suite and Clippy before applying the cumulative `spider-update.zip` archive.
If any check fails, the installer leaves existing source unchanged and retains
ZIP for diagnosis. Inspect Actions logs. No additional YAML is required.

The ZIP is designed to be cumulative over the previously delivered v0.4.3
baseline; it does not include `.github` files. Release notes do not substitute
for a successful GitHub build and tests.

## Next milestone

A formal SpiderBFT state-machine specification (including nil votes, lock
round/unlock proofs, reordering, equivocation and view change), executable
model checking, multiple real validator processes and verified commit rules.
No public/test mainnet until fault injection, independent review, and audits.
