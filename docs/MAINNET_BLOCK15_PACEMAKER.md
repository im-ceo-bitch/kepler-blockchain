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
