# Block 04 — Genesis & Release checkpoint

**Development only. No production genesis, actual issuance, or live Mainnet is authorized.**

## New checks

`testnet/release_policy.py` compares every field of `docs/MONETARY_POLICY_1.0.json` against the exact integer reference, including allocation roles, annual budgets, draft vesting/cliffs, fee split and the explicit blocked state. Numeric atomic values in review reports are decimal strings (avoid JavaScript number rounding). The published document describes the approved economic model and outstanding implementation, not an audited live protocol.

`testnet/genesis_release_review.py` verifies a signed M-01 candidate at height zero, rejects a reused administrative/custody key, checks independently sourced binary, policy, candidate and checkpoint SHA-256 pins and delegates to native `spider-issuance-check` through the offline preflight. This additional role separation is a conservative release-review constraint, not an amendment to M-01. The report includes canonical roles, public keys, addresses, amounts, the rehearsal chain commitment and zero unlocked genesis SPD under the existing research vesting model. The latter is **not approved production liquidity**. The administrative key, 6 allocation keys and 4 validator keys must be distinct for this review. Keys and timestamp must be supplied by the operator, and signatures must be collected via separately trusted custody. Do not use fixture keys or import any live secret into this tool.

On a trusted offline POSIX workstation, after reviewing source and running native tests, use the already signed candidate and independently verified height-zero rehearsal checkpoint:

```sh
python3 testnet/genesis_release_review.py \
  --binary /trusted/spider-issuance-check --binary-sha256 "$REVIEWED_BINARY_SHA256" \
  --policy docs/MONETARY_POLICY_1.0.json --policy-sha256 "$REVIEWED_POLICY_SHA256" \
  --candidate /offline/candidate.json --candidate-sha256 "$REVIEWED_CANDIDATE_SHA256" \
  --proofs /offline/proofs.json \
  --checkpoint /trusted/genesis-checkpoint.json --checkpoint-sha256 "$REVIEWED_GENESIS_CHECKPOINT_SHA256" \
  --trusted-max-ms "$REVIEWED_MAX_MS"
```

The pins must not be obtained solely from the supplier of the same files. The verifier is trusted code, not a sandbox. The report is local and read-only; it contains public key material and must not be automatically published. It never serves as an activation token. The existing `testnet/verify.sh` now exercises this review with native cross-language verification and ephemeral test keys through `private_spd_gate.py` when run in a Rust-enabled environment. The Python unit tests use mocked native subprocess output. Existing Devnet is unaffected.

## NO-GO conditions (all unresolved)

1. Live BFT reactor does not execute the M-01 state transition, durable finalization, security state or actual validator reward payouts. Existing research modules and local journal do not change that fact.
2. Approve actual initial liquidity, exact vesting and reward eligibility, minimum stake, unbonding, slashing and Treasury custody/governance. No default financial decisions are made here.
3. Implement and test isolated permanent Mainnet Node, Wallet API and Root control plane. Embedded Engine and standalone chain still differ. Never relabel the Devnet database, use its keys, or remove existing guardrails.
4. Compile, format, lint, test native Rust sources and run the complete cross-language and multi-node rehearsal with restart, power loss, conflicting votes, network partition and rollback protection; compare exact reviewed source and binaries. The existing Devnet gate alone cannot verify a not-yet-implemented live Mainnet.
5. Complete Xcode builds on macOS and test real device custody and recovery. Obtain independent security review and applicable legal review before any public circulation.
6. After those changes, define a new production genesis format and finalize the actual authorized genesis with real independent public keys and signed approvals. Do not reuse the rehearsal chain identifiers, journal or sample keys. Public opening must preserve the same permanent history.

No production configuration, private key, asset balance, server or website changed by this checkpoint. The release remains blocked.
