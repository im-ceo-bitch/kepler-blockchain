# SpiderBFT Phase 2: crash/replay reliability fix

**Engineering candidate only. NOT production-ready.**

## Crash window fixed in Phase2SafeSigner

Previously a process could fsync a non-NIL lock for `(height, round)` and
crash before returning the signed precommit. A restarted validator then rejected
any retry of that same precommit because `round <= old.round`; this causes
permanent avoidable liveness loss on the affected height. The guarded signer can also replay the exact same-round prevote after
recovery, when it matches the last authenticated durable lock. It
now recognizes the **exact block and round** of the last authenticated durable
lock, authenticates the caller's current-round prevote QC and replays the same
precommit through the existing append-only per-slot signing journal. A different
block cannot pass the recovery branch. A different *valid* quorum subset for
the same block and round is accepted (the vote signature is independent of the
quorum). Conflicting voting in later rounds still requires an authenticated
unlock QC strictly newer than the lock.

## FinalityJournal ownership and corrupted files

The experimental evidence journal previously depended on deleting `LOCK` on
clean exit; after a process crash a stale `LOCK` prevented reopening, and
unlinking the owner file would permit inode-race hazards. It now uses the same
single-owner OS advisory lock as Phase2SafeSigner, retains the owner inode,
and relies on the OS to release the held lock on process termination.
Additionally, symlinked saved manifest/evidence files are rejected before replay.

## CI regression coverage

- Replay the identical signed precommit after reopening the signer journal.
- Replay it with a distinct, fully authenticated same-block quorum subset.
- Reject same-round conflicting targets and later-round conflicting prevotes.
- Reject a simultaneous second FinalityJournal owner.
- Reopen the FinalityJournal after a clean release and verify its existing block.
- Reject symlinked manifest and owner files on Unix.
- Existing Block-1 baseline SHA256 verification, quorum models and protocol
  test fixtures must continue passing.

## Still not established

The reference peer still only proposes one preselected localhost block at
round 0; it does not implement live cross-round proposer/timeout changes,
multiblock autonomous finalization, distributed recovery, dynamic validator sets,
network partition recovery or production key custody. These fixes **do not
finish Block 2**. GitHub CI must compile and run new Rust tests; a green CI is
not proof of Byzantine consensus safety, which needs independent review.
