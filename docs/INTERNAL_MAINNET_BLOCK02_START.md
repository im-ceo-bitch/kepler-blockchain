# Internal Mainnet — Monetary Core / Network Security checkpoint

**OFFLINE RESEARCH ONLY. Do not install this intermediate patch or activate real SPD.**

This checkpoint is cumulative from the original repositories and the previous Block 01 checkpoint. M-01 parameters are unchanged. No genesis has been activated. No funds, keys, infrastructure or live Devnet data have been changed.

## Block 01 progress

- Added `MonetaryReplay::verify_proposal`: signed proposal, domain, parent, height, timestamp, transfer signatures and M-01 execution checked before considering a vote. This is not wired to the running `bft_reactor` or signer; it does not produce signatures.
- `MonetaryJournal` stores complete finality evidence and deterministic state commitments indirectly via replay. The caller must provide a freshly verified genesis and an independently pinned checkpoint on **every open**. Exclusive advisory `OWNER` lock, bounded records (2 MiB each, 32 MiB total, 1024 blocks), strict height filenames, no overwrite, fsync of file/directory, atomic hard-link publication, in-memory publication only after disk commit. I/O failure poisons the current instance. A pending file, truncated history or unexpected entry requires operator review; no automatic deletion or rollback. Dedicated private local directory only, no untrusted concurrent filesystem writer, network filesystem or guarantee against restoring an older external pin. Full replay, not a production database.
- Native CLI supports importing verified evidence into a new journal directory and checking a journal against an external pin. Import is prevalidated as a complete history; I/O failure can leave a partial directory and must not be treated as success.
- Native tests and cross-language gate added for actual reopen, insufficient quorum, duplicate import, interrupted publication, truncation, competing owner. These native tests were **not run** here.

## Block 02 start

- `security_evidence::equivocation_id` verifies both signed Phase2 votes against the same trusted historical validator set; identical target, distinct signer, height, round, step or domain are rejected. The offence ID is canonical per validator/slot, independent of pair order or chosen conflicting targets. This is a proof verifier, not an offence database or adjudication system. A malicious caller supplying its own validator set is outside the trust model. No SPD penalty is executed.
- The same native proof verifier and independent Python oracle are present in Root Engine; Root's legacy settlement remains disabled for permanent SPD domains. No live integration or Treasury custody change.
- Remaining: historical set lookup, durable offence registry and inclusion, actual staking lock/unbond, stake eligibility, slashing amounts and destination, multisig policy and on-chain authorization, signer custody and audited consensus/recovery. Do not infer punishment from proof alone. No approved slashing fraction or staking minimum exists yet.

## Rehearsal CLI (disposable keys only)

```
spider-issuance-check candidate.json proofs.json --import-journal NEW_DIRECTORY evidence.json TRUSTED_MAX_MS EXTERNAL_PIN.json
spider-issuance-check candidate.json proofs.json --verify-journal DIRECTORY TRUSTED_MAX_MS EXTERNAL_PIN.json
spider-issuance-check candidate.json proofs.json --verify-equivocation two-votes.json
```

For all commands the candidate and possession proofs are independently verified by the native CLI. The external pin must come from an independent trusted source; never derive it from the same untrusted evidence and call it rollback protection. The time bound is offline-only, not a production clock. Equivocation review is limited to the pinned rehearsal validator set. No command enables real issuance or spends funds.

## Required before closing Block 01

Active consensus adapter (proposal/prevote/precommit/finalization), production consensus time, epoch/reward distribution and eligibility (including how to avoid circular block commitments), initial liquid supply and vesting beneficiary policies, a production durable state/snapshot engine and verified crash recovery, successful native build and multi-process tests. The isolated research journal does not substitute for these. No mainnet activation until all launch gates pass.

## Verification on this host

Blockchain: 52 testnet + 15 gateway + 6 research Python tests passed. Root Engine: 50 testnet Python tests passed. Seven new independent Python evidence tests per repository. Rust/cargo unavailable; neither Rust native tests nor the CLI cross-language gate executed. No Xcode build or live network deployment. Existing installer formats, compiles and tests native code on GitHub before applying it; manual cross-language gate still required. `testnet/verify.sh` includes this gate. No production readiness claim.
