# Spider Chain — Block 2 cumulative recovery increment (2026-11-02)

**Scope:** Bounded 4-validator SpiderBFT research/devnet reactor. This is an incremental security/liveness hardening patch, not production Mainnet certification or a claim of formal BFT correctness.

**Baseline:** User-supplied `kepler-blockchain-main.zip` (2026-10-31) plus the earlier `spider-update.zip` (2026-11-02). This archive is **cumulative**: it carries every earlier change in that patch, so install this update instead of the earlier ZIP; do **not** apply an outdated patch over it. GitHub main was not independently retrieved.

## Newly addressed

1. **Polka-only recovery.** Verified Polka messages now preserve both their signed block proposal and the independently authenticated prevote QC as individual signed votes. Missing/out-of-order Proposal and Prevote frames no longer prevent late precommit QCs from forming at a lagging node. Already persisted conflicting slots remain rejected. A normal restart re-verifies the saved proposal and votes. Previously saved legacy snapshots containing a `valid` Polka but no separate proposal/prevotes now backfill this material from the authenticated quorum; inconsistent legacy snapshots fail closed.
2. **Strengthening same-block replays.** A proposal replay with the same signed block can now upgrade the persisted valid-round justification when the replay brings a newer authenticated prevote QC. An intermediary stripping optional proof metadata from an earlier packet cannot suppress a stronger later valid-round proof. The block hash and round must be unchanged; an authenticated conflicting signed block is rejected as leader equivocation. Existing stronger QCs cannot be downgraded.
3. **Fail-closed candidate reservation.** The leader refuses a nonregular, symlinked or oversized existing block candidate file. Interrupted/failed candidate reservation fsync causes the active validator process to stop all consensus signing until clean restart. The candidate remains durable before signing the proposer block.
4. **Prior patch retained.** Historical proposal replay after view change, poisoned reactor on uncertain state persistence, duplicate authenticated vote/timeout rejection at restart, and Block 1 integrity gate declarations are retained unmodified.

## New Rust regressions

- `independently_authenticated_polka_recovers_missing_proposal_and_prevotes` (also exercises migration of legacy incomplete Polka snapshots)
- `duplicated_signed_proposal_can_upgrade_to_newer_verified_valid_round_qc`
- `unsafe_candidate_reservation_poison_validator_until_reopen`

In addition, all four Rust regressions from the prior cumulative patch remain in `tests/bft_reactor_hardening.rs`.

## Verification and deployment

- The inherited Python SHA-256 Block 1 integrity gate and independent Block 1 golden-vector gate pass on the staging tree.
- Python weighted-quorum, Phase 2 and bounded two-value reactor models pass.
- The same Python checks are repeated after applying the *finished ZIP* to an untouched copy of the supplied source archive. ZIP paths are root-relative, with no `.github` or repository wrapper.
- **Rust was not compiled or executed in the delivery environment:** no `cargo`, `rustc`, `rustfmt`, or `clippy` binaries are available, and remote dependencies cannot be fetched. The new Rust code and tests are therefore provisional until **GitHub Actions ZIP Installer** performs `cargo fmt`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets`. A red CI result means the update must not be installed.

## Remaining required Block 2 production gates

- Replace the 32-view-change-per-height bounded transcript protocol with a reviewed method supporting unbounded rounds without unsafe resets; independently prove consensus safety/termination under specified partial synchrony assumptions.
- Formal verification or equivalent exhaustive adversarial refinements against the actual Rust implementation, not just the finite 4-round Python model.
- Independent validator crash/recovery, peer partitions and healing, clock drift, malformed messages, failover and throughput/soak tests across separate machines.
- Validated operational rollback protection and single signing-key ownership across hosts, reproducible release builds, independent audit and incident playbooks.
- Block 3 peer authentication and multi-host operational deployment remain separate; do not claim they are solved by this Block 2 patch.

**Release classification:** Bounded Devnet candidate. No real-value operation, Mainnet, or assurance of Byzantine production correctness.
