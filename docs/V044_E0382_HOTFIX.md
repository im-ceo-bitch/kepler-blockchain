# Spider Chain v0.4.4: E0382 build hotfix

**Target:** `tests/bft_session_v043.rs` (both test cases using `ledger` after moving it into `ResearchSession::new`).

**Change:** clone the in-memory research test fixture before passing ownership:

```rust
ResearchSession::new(ledger.clone(), set.clone(), 0, None).unwrap()
```

The original `ledger` is still available to construct and validate test proposals. No consensus rules, signatures, fee rules or protocol serialization were changed.

**Verification status:** archive structure, integrity, and exact source diff checked locally. Rust compiler/toolchain is not installed in the producing environment; `cargo fmt`, `cargo check --all-targets`, `cargo test --all-targets`, and `cargo clippy --all-targets` MUST all pass in GitHub Actions prior to accepting the update.

**Install:** upload as `spider-update.zip` to the repository root. Do not create or modify any GitHub Actions workflow. If a previous ZIP is present, replace it before upload. The existing staged installer should only publish to `main` after validation, removing the ZIP as part of the same commit.
