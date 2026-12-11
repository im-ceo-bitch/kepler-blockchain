# Internal Mainnet — block 01 development checkpoint

**OFFLINE RESEARCH ONLY. Not a live settlement engine. Not for deployment or real funds.**

Four delivery blocks: (1) Monetary Core; (2) Network Security; (3) Production Infrastructure; (4) Genesis & Release. This checkpoint continues block 01 and supersedes the intermediate stage 1/2 patches; block 01 is not closed.

## Implemented

- Existing approved M-01 supply arithmetic is unchanged. Offline candidate state includes balances, vesting, fees, nonces and the segregated reward reserve.
- `MonetaryReplay` independently executes a candidate block, verifies transaction and state commitments, and requires valid proposal, prevote and precommit certificates. Four equal-power validators, strictly more than two thirds (3/4), round zero only. This is NOT integration into the active network reactor or signer.
- The rehearsal domain and genesis commitment bind role assignment, validator set and verified issuance-manifest message. The native CLI first verifies the original genesis and all possession proofs. The public research constructor is not itself a proof verifier; never treat a constructor call as authorization.
- Offline batch recovery is atomic in memory: the complete sequence must match a separately trusted checkpoint (`chain_id`, `genesis_hash`, `height`, `tip`, `state_root`). Missing, reordered, duplicated, invalidly signed or altered records must fail. No mutable state is published on partial success.
- The native CLI reads bounded regular files and requires a trusted checkpoint for multi-block replay. A checkpoint from the same untrusted source as the history does not establish rollback protection. The checkpoint itself is not a quorum certificate; it must be obtained independently and pinned by the operator.
- Independent Python fixtures for two successive signed blocks, and native Rust test for pinned batch replay, including atomic failure on insufficient quorum and wrong commitment. Fixtures use disposable keys only.
- Root's older embedded Engine rejects reserved permanent SPD domains; it does not share the new native replay runtime yet. The independent Python oracle is synchronized across both repositories.

## Verification

From the blockchain root, after the final cumulative update is applied on an isolated build host:

```sh
cargo fmt --all
cargo check --locked --all-targets
cargo test --locked --all-targets
cargo build --locked --release --bin spider-issuance-check
python3 -m pip install -r gateway/requirements-ci.txt
python3 testnet/private_spd_gate.py target/release/spider-issuance-check
```

`testnet/verify.sh` already includes the native cross-language gate. The installer compiles and runs native tests but does not independently run this Python cross-language gate. For manual offline replay:

```sh
spider-issuance-check candidate.json proofs.json --describe-rehearsal
spider-issuance-check candidate.json proofs.json evidence.json TRUSTED_MAX_MS independently_pinned_checkpoint.json
```

`TRUSTED_MAX_MS` is an operator-supplied rehearsal time bound, not production consensus time. The 60-second step bound and no-round-change rule are conservative research restrictions and cannot support a live network after downtime. The approved reward decay is not changed; reward payment to eligible validators remains unimplemented. Vesting/fee timing are draft rules; no automatic issuance or genesis activation is allowed.

## Actual validation on this host

66 Python tests passed (45 testnet, 15 gateway, 6 research). 43 Root Engine Python testnet tests passed. This does not exercise native consensus execution. Rust/cargo unavailable; native tests and CLI cross-language gate have NOT run. No Xcode build, live validator run, durable mainnet commit or independent security review was performed.

## Remaining before block 01 is complete

Production time and reward eligibility, stake-aware distribution, validated issuance/vesting beneficiary and initial free supply policy, wiring into pre-vote and final commit paths, persistent evidence journal/atomic state recovery, native builds and real multi-process test gates. Restore/replay here verifies a bounded provided history against an external pin; it does NOT implement crash-safe durable storage. Do not remove the mainnet activation guard. Neither this checkpoint nor a successful unit test authorizes real-value use.
