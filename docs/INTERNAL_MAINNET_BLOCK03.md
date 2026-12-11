# Internal Mainnet — Block 03 infrastructure checkpoint

**OFFLINE REHEARSAL ONLY. LIVE ISSUANCE AND SETTLEMENT BLOCKED.** M-01 monetary parameters unchanged. No live network, private keys, balances, configuration or signing state modified.

## Offline release preflight

`testnet/mainnet_preflight.py` accepts a local, independently reviewed and SHA-256-pinned `spider-issuance-check` executable, signed M-01 candidate, proofs, bounded rehearsal evidence and an independently trusted checkpoint file. The operator must obtain the binary/checkpoint pins and trusted maximum timestamp from a separate trusted channel. Do not derive trust from the same supplier as the evidence. This tool is for a trusted offline POSIX workstation, not a web service or a sandbox for arbitrary executables.

The wrapper checks exact file pins, JSON schema/duplicate fields, candidate signatures with the Python verifier, rehearsal chain domain, history length and final commitment, then executes the pinned native binary on private temporary copies. It verifies the native report and integer supply/reward pool against the independent policy calculation. All inputs remain unchanged; the only report is printed to stdout. Native replay must succeed or no report is returned. Reports always have `live_issuance_authorized: false`. No service, keys, network, RPC, genesis publication or actual monetary authority is created. Height zero is a candidate review, not a multi-node acceptance test. The native checker is still the essential full verification of all signatures and state transitions; wrapper tests use a mocked native result and are not substitutes.

Example (only AFTER a successful native build/test on a reviewed source revision, with reviewed binary and checkpoint pins):

```sh
python3 testnet/mainnet_preflight.py \
  --binary /trusted/spider-issuance-check \
  --binary-sha256 "$REVIEWED_BINARY_SHA256" \
  --candidate /offline-review/candidate.json \
  --proofs /offline-review/proofs.json \
  --evidence /offline-review/evidence.json \
  --checkpoint /trusted/checkpoint.json \
  --checkpoint-sha256 "$TRUSTED_CHECKPOINT_SHA256" \
  --trusted-max-ms "$TRUSTED_MAX_MS"
```

Existing `testnet/verify.sh` remains fail-closed and calls the real native cross-language gate `private_spd_gate.py`; that gate now also executes the new wrapper on signed disposable two-block evidence. Run only in an isolated test environment. Do not use fixture keys for any permanent network.

## Remaining production blockers

- Monetary and security rehearsal state is still not integrated with live BFT voting/finalization/durable storage; reward payout, stake rules, penalties and Treasury custody/rotation require implementation/approval.
- There is no live Mainnet Node or Mainnet Wallet API. Legacy devnet transfer rejection and Root authority pins remain intact. Do not relabel an existing Devnet or expose its gateway as Mainnet.
- Native Rust format, check, tests, lint and multi-process acceptance must pass on reviewed sources. No `cargo`/`rustc` in this environment; DNS could not resolve the upstream Rust distribution. Xcode also unavailable. Native preflight and independent security audit not performed.
- Require a real recovery/restart and fault-injection trial on isolated nodes, external review, trusted permanent genesis and explicit release approval before allowing live funds. Do not use the preflight report as an activation flag.

## Local verification this checkpoint

Blockchain Python 90 passed (69 testnet including 7 new wrapper tests, 15 gateway, 6 research). Root Python 220 passed, 19 skipped across Engine, Node and CI; Swift parser accepted App and Tests, isolated Foundation readiness model type-checked. Static Python and shell syntax checked. No native Rust, Xcode or live Mainnet test performed. Cumulative archive is a development checkpoint, not a release.
