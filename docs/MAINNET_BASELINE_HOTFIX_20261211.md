# Mainnet rehearsal baseline hotfix — 2026-12-11

The ZIP installer log `logs_131812661326.zip` reports successful formatting,
`cargo check --all-targets`, and completed Rust suites including M-01 replay
and secured reactor tests. The first failing test is `block1_baseline`, with
nine new Rust modules missing from the frozen file-set manifest. The test run
aborted before Clippy. Two modified legacy paths also have stale hashes:
`src/bft_proposal.rs` (round-zero secured proposal signing) and `src/storage.rs`
(refusal to open mutable local storage for offline SPD candidates).

This cumulative patch retains every file from Final Integration 02 unchanged
and adds an explicit M-01 source classification in the baseline gate, an active
manifest preserving all 50 other legacy digests, and regression tests. The
historical Identity manifest is unchanged and cross-checked. Newly classified
paths must exist as regular files; unknown top-level Rust/Python gate paths
still fail the file-set check. Evolving Rust modules remain subject to the
unchanged installer format/check/test/Clippy steps. This is not a security
attestation. No monetary rules, runtime code or activation boundaries changed.

Local checks: `python3 tools/block1_core_gate.py` and
`python3 -m unittest discover -s testnet/tests -p 'test_*.py'`. Re-run the full
GitHub installer; Rust/Clippy after the fix were not executed locally.
