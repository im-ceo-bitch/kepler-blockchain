# Spider Chain v0.4.5: process isolation and mathematical safety prerequisite

**Status: research only. No block finality. No real SPD/USDT.** This release
is intentionally a verification milestone, not a money-handling release.

## Exact additions

- `tools/four_receivers_smoke.py`: starts **four separate `spider-node` OS
  processes**, each bound to `127.0.0.1` on a different ephemeral TCP port.
  Each process independently receives authenticated prevotes from three
  separate known public test validator keys via the existing signed TCP
  wire format. Each must report a verified **3-of-4 prevote quorum**.
  Two additional receiver processes verify that **2-of-4 cannot form a
  quorum** and that an **identical retransmission is not a second vote**.
  No bytes in the live node core are changed by this milestone.
- `tools/bft_quorum_model.py`: exhaustive reference-model exploration of all
  four-member validator power configurations with weights 1–4, Byzantine
  masks with strictly less than 1/3 voting power, and honest A/B/abstain
  assignments at a single height spanning rounds. Checks quorum intersection
  and absence of conflicting >2/3 certificates under the *strong per-height
  honest signer lock*. Includes an explicit counterexample once faulty power
  exceeds the model's assumption.
- `tests/bft_process_smoke_v045.rs`: makes both checks part of existing
  `cargo test --all-targets` in the **existing installer**. No YAML changes.

## Limits (critical)

This is **not** the live SpiderBFT consensus algorithm. The four processes
are authenticated **receivers**, not autonomous proposing/voting validators.
They do not commit ledger state and do not elect leaders or handle nil votes.
The reference model independently checks a prerequisite: it **does not**
verify that the Rust code implements every safety rule, that crash recovery
is sound, or that partial-synchrony liveness holds. In particular, the
conservative first-vote-per-height lock intentionally risks permanent stalls.

## CI acceptance commands

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
python3 tools/bft_quorum_model.py
```

`cargo test --all-targets` executes the separate-process test automatically.
The ZIP installer already compiles, tests and lints the candidate before
committing and deletes the archive after a successful installation.

## Next major engineering work

Before finality: independently specified transitions with nil votes,
lock/unlock justification, timeout certificates carrying safety state,
deterministic network schedules, crash/restart and byzantine fault injection,
then independent review and a four-active-validator local devnet. Do not
use the existing candidate-QC as ledger finality.
