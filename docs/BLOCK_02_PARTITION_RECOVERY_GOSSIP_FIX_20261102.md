# Block 2 — four-process partition recovery (CI candidate, 2 Nov 2026)

## Actual regression

Source: `logs_112184220231.zip`, GitHub Actions `verify-and-install`.
`cargo test --all-targets` compiled and ran `bft_reactor`. Its
`independent_process_partition_restart_and_leader_failure` test failed
in **phase 4**, after the 2+2 partition healed. Validator 0 reached height 0,
round 4, accepted 725 inbound messages, rejected 0, and expired its 45-second
bounded deadline. Peer validators were also behind. The previously failing
`valid_round_qc_carries_locked_value_to_new_leader_after_restart` passed.

The record establishes lost liveness, not a proof of the root cause. The
existing runtime repeatedly transmitted the complete current-and-historical
reactor outbox at one 350ms cadence. Each round adds signed timeouts, votes,
proposals and evidence; repeated historical traffic competes with current
round messages for the single-threaded receiver and synchronous TCP sender.

## Candidate repair

Only `src/bft_runtime.rs` changes runtime behavior:

- Split authenticated outbound messages into **priority** (current-round
  proposals/votes/timeouts, all round certificates, Polka and finalized commits)
  and historical backfill. Safety verification is unchanged.
- Send priority messages immediately when they change and every 350ms as a
  loss-tolerant retry; hash comparison is a local scheduling hint only.
- Send bounded rotating historical backfill (up to 32 messages every 900ms).
  A persistent per-height cursor ensures eventual replay without starvation.
- Keep consensus batches ahead of any pending signed transfers.
- Retain the original 45-second four-process test, its 2+2 safety assertion,
  and all original quorum/signature/finality checks. Add a unit test for
  priority classification and fair historical replay.

All previous cumulative Block 2 changes are included. This patch does **not**
assert that congestion was the only cause; additional root causes can only be
excluded by a successful Rust integration run and repeated stress tests.

## Release gate (mandatory)

The ZIP installer must pass `cargo fmt`, `cargo check --all-targets`,
`cargo test --all-targets` and `cargo clippy --all-targets` **before** it
commits any patched files. The failed scenario must additionally be rerun:

```bash
for attempt in 1 2 3; do
  cargo test --locked --test bft_reactor \
    independent_process_partition_restart_and_leader_failure -- --exact --nocapture || exit 1
done
```

A green run is a CI requirement, not a production security certification.
No Rust toolchain is available in the local artifact environment; Rust build,
unit tests and the four-process process test have **not** been run here.
