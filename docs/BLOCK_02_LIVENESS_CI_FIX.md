# SpiderBFT: 31 October 2026 subsequent liveness correction (CI candidate)

## What the latest GitHub Actions log actually proves

Input: `logs_111617588912.zip`, CI run ending 2026-10-31 06:25 UTC.

- ZIP validation and staging succeeded: **36 files, 328939 bytes uncompressed**.
- The Rust project compiled and 10 of 11 `bft_reactor` tests passed.
- `independent_process_partition_restart_and_leader_failure` failed:
  `validator 1: bounded validator run expired: reached height=0 round=1, target height=2, peers=3`.
- **The log does not include individual peer states**, so it does not establish
  whether the round-1 validator failed because of a missed quorum, expired peer,
  incomplete replay, or an outbound/inbound transport problem. No claim is made
  that one particular failure mechanism was conclusively identified.

## Candidate implementation changes

1. `src/bft_reactor.rs`: verify a future-round leader proposal and its complete,
   signed view-change chain *before* advancing a lagging validator through each
   intermediate round. Missing or invalid certificates never advance state.
   Signed old timeouts are accepted as idempotent replays without rewinding.
2. `src/bft_reactor.rs`: send certified blocks and round certificates ahead of
   old votes, so late receivers are less likely to starve in a replay backlog.
   Historical votes are still retransmitted for late QC completion.
3. `src/bft_runtime.rs`: reduce repeated full-state transmissions from every
   30ms to every 100ms, continue disseminating evidence up to 8 seconds after
   reaching the target, and return success if target height was achieved just
   before the bounded run ended. The 45-second target deadline and the four-
   process partition/restart/leader-failure acceptance test are not weakened.
4. `src/bft_runtime.rs`: log reactor height, round, accepted/rejected message
   counts, send failures and the latest rejection reason; allow the next CI
   failure to identify an actual phase/peer rather than hiding the problem.
5. `tests/bft_reactor.rs`: regression test for authenticated future-round
   proposal catch-up, missing-certificate rejection, duplicate replay and
   durable restart. The existing multi-process test is retained and reports
   all peer logs on failure, with phase markers.

## Verification boundaries

The source can be validated locally with `tools/block1_release_gate.py`,
`research/block23_completion_audit.py` and bounded Python BFT models. Those
checks **cannot validate compiled Rust** or prove Byzantine consensus safety.
This ZIP is an **untested Rust CI candidate** until GitHub Actions has run.
Do not switch to Block 3 or integrate real-value tokens until acceptance and
security review are complete.

For a reliable acceptance run on GitHub Actions, rerun the original test
(without changing or skipping it) after the normal all-targets suite:

```sh
for i in 1 2 3; do
  cargo test --locked --test bft_reactor \
    independent_process_partition_restart_and_leader_failure -- --nocapture || exit 1
done
```
