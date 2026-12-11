# Block 15 — native conservative pacemaker and process acceptance candidate

Base: successfully installed Block 12–14 cumulative mTLS fix, as reported by the owner. This is a three-file incremental update. Do not apply it to an older base. The current checked snapshot was reconstructed from the last provided source archive plus the Block 11 and mTLS ZIPs; the live GitHub tree was not retrieved.

## Native changes

- `SecuredPacemaker` in the actual `SecuredReactor` module uses a bounded monotonic local timer (100 ms–60 s). It resets on a change of height or round, not on a peer message. It can only request the existing conservative signed timeout, never advance a round on a local clock alone. An already reserved block vote or lock prevents a timeout. An existing NIL reservation may be re-emitted. Invalid recovery state remains an error. Restarting a timer cannot erase durable signer reservations.
- Existing M-01 rehearsal test module adds a native multi-process loopback scenario. One parent validator and two child validators obtain timeout signatures with the original leader absent. The parent assembles the verified quorum, advances the round, proposes a real M-01 rehearsal block, and collects prevotes/precommits over the existing TCP transport. It kills one child after precommit, reopens with an independently known genesis pin, checks the recovered vote, and finalizes. The original leader then starts and verifies the same certificate. All stores and fixed test keys are disposable. Child processes are bounded and cleaned up by the parent. The two automatic child timers are deliberately one-shot in this scenario; the test coordinator explicitly distributes certificates.
- Existing production activation guards, monetary policy, wire domain, legacy Devnet and SHA-256 manifest are unchanged.

## Verification

Locally executed in the reconstructed candidate: 114 testnet, 18 gateway, 6 research Python tests, 50 historical hashes. The testnet suite includes negative tests that intentionally print failure/skip examples. No Rust toolchain is available here. The new native test is not an executed result. Installer must format and run all Cargo targets before applying. Run targeted test after installation:

```
cargo test --locked --lib block15_pacemaker_missing_leader_and_process_recovery -- --nocapture
```

## Unresolved production blockers (Block 15 is NOT complete)

- V2 still cannot safely progress from arbitrary split block votes. A timeout is not an unlock certificate. A complete higher-round valid-QC proposal format, persistent lock transition rules, NIL phase handling and compatible historical replay are needed. Do not relax the existing lock checks to make the test pass.
- No autonomous distributed pacemaker daemon: this test drives round proof propagation explicitly. It does not test a 2+2 partition with previously reserved conflicting votes or multi-height asynchronous recovery.
- Existing Python mTLS relay remains read-only; it does not transport signing requests. Native inter-server authenticated voting remains outstanding. The new process test is loopback-only and must never use real keys.
- No Rust compilation, native acceptance, independent security audit, or genesis activation authorization has been performed here. Root is unchanged. No real SPD have been issued.

## Follow-up: Block 15 recovery hardening

This additive candidate is based on the owner-confirmed Block 15 formatting fix.
The source tree was reconstructed locally from the uploaded repository plus the
Block 11 baseline fix, mTLS fix, and Block 15 fix. It is not a fresh Git checkout.

- `SecuredRoundDriver` collects independently verified, deduplicated timeout
  signatures and advances the current conservative V2 round on a strict quorum.
  It arms the next monotonic timer at the transition. It does not manufacture a
  signature on receipt of a peer message or release a durable block lock. A
  caller still needs to disseminate timeout messages and drive the event loop.
- `synchronize_any` tries up to four distinct loopback endpoints, with bounded
  frame size, a 5-second per-request limit and a 30-second network-fetch deadline.
  Each candidate is independently re-executed before selection; the entire suffix
  must match the independent target checkpoint. It never trusts a peer's ACK.
- `catch_up` preflights the current local round/lock and journal record/height/byte
  capacities before writing. An actual disk I/O failure can still leave a durable
  prefix; recovery requires an external verified checkpoint. This is not a
  transactional database or an all-or-nothing disk transaction.
- Exact current-tip finality retries authenticate the incoming certificate, compare
  the complete block and security sidecar with the committed record, and return
  the existing checkpoint without a second write. Conflicting retries fail.
- `block15_round_driver_and_multi_peer_recovery` is an added Rust test: three
  independently driven reactors collect votes, reject invalid/duplicate votes,
  rotate without the original leader, commit an M-01 block, reject a tampered
  duplicate, fetch from a second peer when the first has no certified evidence,
  and reopen all four stores at the same external pin. It is a local test, not
  four production servers. The earlier OS-child process test is retained.

Acceptance commands on a Rust-enabled environment:

```
cargo fmt --all
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo test --locked --lib block15_round_driver_and_multi_peer_recovery -- --nocapture
cargo test --locked --lib block15_pacemaker_missing_leader_and_process_recovery -- --nocapture
cargo test --all-targets --locked
cargo clippy --all-targets --locked
```

Local execution: 114 testnet + 18 gateway + 6 research Python tests passed;
50 historical checksums passed; Python syntax checks passed. No Rust compiler
or formatter available; neither new native compilation nor test execution is
claimed. No changes to M-01 economic rules or production activation guards.

**Block 15 acceptance remains open.** The V2 timeout proof only excludes prior
block prevotes; a split-vote round still cannot always progress. Do not convert
it to a generic timeout or allow a new conflicting block by bypassing Safe
Signer. A new, separately domain-bound view-change protocol that carries and
validates highest valid-round prevote QCs and retains locks through restart is
needed, alongside a continuously running native peer transport with authenticated
connections and four independent-process failure/partition tests. Existing mTLS
is still evidence-only. The V2 protocol, Devnet, and existing chain IDs must not
be silently changed. No real-money activation or security certification.

## Combined follow-up: V3 proof and native authenticated vote transport

This patch includes the previous uninstalled four-file recovery hardening
candidate, plus the new files below. Install over the owner-confirmed Block 15
format fix. No prior recovery ZIP needs to be installed separately.

- `src/secured_v3/round_change.rs`: domain-separated report and certificate
  verifier; validates genuine signed prior prevote quorums, rejects duplicate
  reporters and wrong slots/domains, selects the highest QC, and checks
  proposal eligibility relative to an externally supplied durable lock. Tests
  cover 2+2 prevotes without a QC, conflicting locks, a valid higher QC, and
  tampering. The module does not manufacture a timeout or release a lock.
  `spider-m01-v3-rehearsal-` is an experimental domain, not a live chain ID.
- `research/native_mtls`: independent Rust crate using rustls TLS 1.3, CA and
  hostname validation, leaf SHA-256 pins mapped one-to-one to validator keys,
  ALPN separation, bounded frames, absolute socket deadlines, and signed vote
  or round-report messages. No remote sign commands. Includes a bounded
  single-slot quorum inbox that rejects duplicate/conflicting votes. The
  transport ACK is only receipt, never a vote or finality acknowledgement.
  New test creates disposable certificates with OpenSSL, checks a valid
  signed-vote TLS roundtrip, rejects a TLS/consensus identity mismatch, and
  checks a 2+2 split cannot be mistaken for a quorum. The caller must own
  acceptance, concurrency limits, actor state, certificate custody and timing.
  The new crate does not modify the main Cargo.toml or Cargo.lock; it needs its
  own dependency resolution and reviewed lockfile. It is NOT built by the
  existing root ZIP Installer. No actual TLS test in this crate was run here.
- `testnet/block15_native_acceptance.py`: explicit native verification runner
  for both crates. Produces a blocked report even if component tests pass.
  The existing GitHub installer compiles the main crate and its new V3 test.
  On a Rust/OpenSSL host, separately format and validate the TLS crate:

```
cargo fmt --manifest-path research/native_mtls/Cargo.toml
python3 testnet/block15_native_acceptance.py
```

Exit 1 = missing/failed checks; exit 2 = component checks pass but release is
still blocked. Do not bypass or treat either as approval to issue SPD.

Local reconstructed-tree checks: 114 testnet, 18 gateway (9+4+5), 6 research
Python tests, 50 historical checksums. All passed. The new acceptance runner
was executed: baseline passed; all Rust checks were not run (cargo unavailable).
The native TLS crate has not been compiled, formatted or tested; dependency
resolution is not verified and no lockfile is fabricated.

Remaining blockers: durable V3 close-round/report signing and lock recovery,
V3 proposal format and finality journal replay, an autonomous multi-host actor
with certified synchronization, live partition/crash trials, and independent
review. The proof verifier and TLS inbox are foundations, not a complete BFT
protocol. V2 behavior and activation guards remain unchanged. No permanent
SPD, real keys, production genesis or mainnet deployment in this patch.
