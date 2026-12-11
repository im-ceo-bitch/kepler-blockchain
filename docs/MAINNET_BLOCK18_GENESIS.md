# Block 18 — signed funded genesis ceremony and release acceptance

**OFFLINE REHEARSAL ONLY. No production authorization.** This step closes the
missing operator interface for the Block 16 signed-funded candidate. It does not
turn the V2/V3 experimental consensus into a production network. No keys,
production timestamp, permanent chain, approval signatures or spendable SPD are
included in this update. Do not use a test key or copy Devnet balances.

## Operator procedure

1. Build and review the exact revision of Blockchain on an isolated host. Run
   `bash testnet/verify.sh` and the separate native TLS acceptance
   `python3 testnet/block15_native_acceptance.py`. The latter generates an
   experimental crate lockfile; review it before pinning. Exit 2 from that
   diagnostic means its component tests passed, not Mainnet approval. Test
   independent machines, partitions, restart and recovery separately. Root must
   pass its own macOS/iOS native builds and Engine comparison.
2. Resolve every field in `docs/MAINNET_RELEASE_DECISIONS.example.json` outside
   the source repository. The proposals in the security policy document are
   not approved defaults. Independently review consensus membership/time,
   vesting, fee and reward eligibility, liquidity custody, slashing, treasury
   recovery and legal constraints. No public sale is authorized by this tool.
3. Collect only public keys from independently controlled signing devices:
   administrative owner, six allocation owners, four validators, each Treasury
   approval key and liquidity owner. No duplicates or known demo keys. The
   admin is not a custody key. Keep private keys offline on their devices.
4. Prepare the upstream M-01 candidate using `testnet/private_spd.py prepare
   --mainnet --spec <spec> --out <candidate>`. Have every required key sign the
   upstream candidate's exact `proof_message_hex` bytes; store the public-key
   to signature mapping in proofs.json. Do not sign the hexadecimal text.
5. Prepare funding terms using the schema below. Integers are atomic SPD or
   explicit milliseconds as named. `unbond_blocks` remains a committed legacy
   policy field, positive even though the timed path uses `unbond_ms`.
   All fields below must be supplied explicitly. The values in the example file
   are null/empty placeholders, intentionally invalid for native execution.
6. Independently pin SHA-256 of the executable, published M-01 policy, candidate,
   proofs and unsigned funding terms. On the trusted offline host run:

```sh
python3 testnet/block18_genesis_ceremony.py preview \
  --binary /trusted/spider-issuance-check --binary-sha256 "$BINARY_SHA" \
  --policy docs/MONETARY_POLICY_1.0.json --policy-sha256 "$POLICY_SHA" \
  --candidate /trusted/candidate.json --candidate-sha256 "$CANDIDATE_SHA" \
  --proofs /trusted/proofs.json --proofs-sha256 "$PROOFS_SHA" \
  --funding /trusted/funding-terms.json --funding-sha256 "$TERMS_SHA" \
  --trusted-max-ms "$REVIEWED_MAX_MS"
```

   Independently review and pin the returned checkpoint (write its exact JSON
   object to checkpoint.json). Each required funding signer signs the exact
   `signing_message_hex` bytes returned by the native preview. The six allocation
   owners, four validators, all Treasury signers and liquidity owner must sign;
   the administrative key already signs the upstream candidate. This is distinct
   from subsequent Treasury transfer quorum authorization.
7. Create a separate signed-funding.json with the same four terms fields plus
   `approvals` (array of objects with `signer` and `signature`, canonical hex).
   Independently pin its SHA. Repeat the command with `review` instead of
   `preview`, the new signed-funding file and pin, and add
   `--checkpoint /trusted/checkpoint.json --checkpoint-sha256 "$CHECKPOINT_SHA"`.
   Review recomputes the preview, verifies all funding signatures independently,
   verifies every monetary account through the native executable, checks exact
   atomic supply, vesting, bonds and liquidity, and never starts a node. The
   temporary executable and checked bytes are private copies. Parent directories
   and trusted binary must be controlled by the operator; this is not a sandbox.
8. The report is an offline review, not an attestation or launch certificate.
   Import the signed-funded history and independent pins into Root only via the
   existing local account review operator procedure. Never treat the rehearsal
   values as live balances. Keep all keys, pins and internal data out of public
   docs. Publish approved policy with truthful implementation and audit status.

## Acceptance scope

The new Python tests use a mocked native verifier, and check pin tampering,
missing or duplicate signatures, role overlap, invalid time and bond terms,
invalid signing messages and account balance mismatch. The native disposable
`block18_native_genesis_gate.py` constructs fresh temporary keys, runs the real
preview and review, verifies all 11 accounts and rejects missing signatures.
It is now called by the strict `testnet/verify.sh` and release diagnostics.
No test result is a substitute for a native build or independent audit.

Open production blockers: autonomous durable V3 consensus/Safe Signer/lock
transfer and authenticated multi-host runtime, membership rotation and storage
retention, agreed timed monetary/security terms, Root Engine parity, native
Wallet transfers, native builds and independent security review. The existing
activation guard remains closed. No public or internal live issuance is enabled.
