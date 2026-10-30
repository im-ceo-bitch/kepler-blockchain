# Block 02 baseline hotfix — rustfmt-safe checksum guard

The first cumulative Block 02 update failed in the GitHub ZIP installer **after**
`cargo fmt` because `tools/block1_release_gate.py` declared `BLOCK2_OWNED`
**twice**. The second assignment accidentally omitted
`tests/bft_native_certified_process.rs`, so the Block 01 baseline continued to
check the pre-rustfmt SHA-256 of a file that was expected to evolve under Block 02.

## Correction

- Keep **one** explicit `BLOCK2_OWNED` set with the Native Process test included.
- Remove that single Block 02 test from the immutable Block 01 hash manifest.
- Update the hash of the edited release-gate script in the same manifest.
- Preserve exact SHA-256 verification for every remaining Block 01 file.
- Require all Block 02-owned Rust files to be regular files (not symlinks).
- Validate the evolving Rust files through the installer's `cargo fmt`,
  `cargo check --all-targets`, `cargo test --all-targets`, and
  `cargo clippy --all-targets`.

`cargo test` must fail if the native multi-process validator test fails. This
hotfix does **not** assert SpiderBFT is production-safe or live-finality-ready.

This ZIP also includes every previously bundled Block 02 file: it can replace
an uninstalled/failed cumulative ZIP directly. GitHub installer workflow files
are unchanged.
