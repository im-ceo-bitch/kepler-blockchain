# Block 14 — Internal Mainnet release diagnostics

**Release decision: NO-GO.** This is a diagnostic update, not an activation or
production genesis. Approved M-01 remains unchanged. The prior ZIP installer
success is not evidence that Blocks 12–14 passed native CI or that Mainnet is safe.

## Reproduce the report

On an isolated, trusted build workstation, extract the reviewed Blockchain and
Root repositories; apply their corresponding cumulative patches. Install the
existing `gateway/requirements-ci.txt` and Root Node dependencies in an isolated
Python environment, and Rust stable with rustfmt/clippy. Use only disposable
keys and fresh test directories. Do not run on a production validator.

```
python3 testnet/release_acceptance.py --root ../kepler-root-main --native > release-report.json
```

Exit 2 means diagnostics ran but activation is blocked; exit 1 indicates a
failed diagnostic or changing input source. Exit 0 is intentionally unavailable.
Each subprocess records its exit code, status and output digest, not its raw
output. Re-run a failed command directly in the isolated checkout to inspect
logs. A `pass` for a unittest suite means the runner succeeded, not that every
individual case executed (environment skips may exist). Source hashes cover
listed scopes, not a signed Git commit or complete build provenance. Compare
reports against independently obtained source commits and review all differences.
The tool never reads a live chain or accepts an approval token; no flag can enable
issuance. `--native` additionally requests formatting, locked compilation, Rust
tests, strict Clippy, release binaries and the disposable cross-language genesis
check. It does not launch a persistent network; existing native tests may start
local research processes. Missing native tools are reported as not run.

The normal ZIP installer runs staged formatting, check, tests and lint but does
not execute the full Python and release-binary acceptance sequence. Separately
run the existing `bash testnet/verify.sh` on an isolated host to exercise the
legacy four-validator local acceptance gate. That gate exercises **Devnet**, not
a live M-01 Mainnet. Do not treat either gate as a Mainnet attestation.

## Mainnet acceptance criteria (all pending unless independently demonstrated)

| Gate | Required evidence |
|---|---|
| BFT safety and liveness | Review cross-round lock transfer, conflicting quorum prevention, authenticated proposals and autonomous timeout/pacemaker; native fault scenarios with 1 offline node, 2+2 partition and healing, split votes, stale rounds and restart at each durable boundary. |
| Mainnet runtime | Separate M-01 daemon and genesis domain; mutually authenticated peer transport, exclusive durable signer state, stable storage, authenticated bounded catch-up, no reset/faucet in runtime. |
| Economy | Approved integer initial liquidity, actual vesting schedule, reward eligibility/epoch and rounding, fee minimum and distribution, conservation/cap checks against executed state. |
| Validator security | Approved bond funding/minimum, unbonding/evidence windows, penalty schedule, validator-set membership changes and custody separation; no reward manipulation or arbitrary mint. |
| Treasury | Approved independent signer keys and threshold, recovery and rotation process, verified transaction authorization and no admin bypass. |
| Clients | Root Engine pinned to actual formatted upstream commit; preserve Root-only modules; Xcode iOS/macOS builds and tests; separate Wallet client and live chain-pinned API. |
| Final review | Independent protocol and operational audit, backups/restore tests, explicit release approval against exact signed source, binary, policy and genesis commitments. |

## Decisions still required

`docs/MAINNET_RELEASE_DECISIONS.example.json` is a non-executable review template.
Null means unresolved. Do not fill it with default test values. It deliberately
cannot be passed as a genesis spec or accepted as proof of approval. In particular,
M-01's rehearsal snapshot locks all genesis allocation funds. Production must
explicitly resolve validator initial bond funding and liquidity without increasing
the approved supply, bypassing vesting or using Devnet balances.

## Genesis ceremony (procedure, not performed)

1. Close every acceptance gate; independently verify release source and binaries.
2. Approve the complete production policy and exact atomic allocation schedule.
3. Generate fresh permanent keys on their designated custody devices; retain only
   public keys for configuration. Never reuse disposable V1/V2 or Devnet keys.
4. Create and independently review a canonical production genesis with explicit
   production chain domain, timestamp, policy commitment and initial validator set.
5. Obtain independent custody/validator approvals bound to the exact genesis;
   archive the signed commitments and tested recovery procedure offline.
6. Start the private production network only with a reviewed runtime and verify
   its genesis, balances and finality from independent nodes before enabling any
   Wallet transaction access. Publish the policy and factual network status.

The existing `genesis_release_review.py` can review a signed **rehearsal**
candidate at height zero with a pinned native verifier and checkpoint. It is not
step 4 or 5 for production. No permanent keys, genesis or live SPD are generated by
this update. The current conservative V2 adapter may stall on split votes; this
is a known liveness gap, not a completed production consensus.
