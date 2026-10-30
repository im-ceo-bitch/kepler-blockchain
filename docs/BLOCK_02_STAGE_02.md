# Spider Chain — Block 02, Stage 02: autonomous multi-process reference network

**Status: test-only protocol reference. No mainnet, no finality, no valid real-money transfer.**

## What was built

- Four **separate operating-system processes**, each with its own TCP listener, Ed25519 test identity, message validation, signing journal and independent voting decisions.
- The leader sends a signed candidate proposal. Other nodes decide autonomously to issue a `prevote` after validating it. After authenticating a strict `> 2/3` prevote quorum, each node independently signs its `precommit`. A `> 2/3` precommit quorum produces **research certificate evidence only**, not a ledger commit.
- All messages are bound to network ID, genesis, validator set, height, round and block commitment. Peer connections are strictly loopback and message frames have size limits.
- Per-validator signing journals are created and synced before a message is broadcast; replaying the same vote is idempotent, while corrupt records stop signing.
- The parent test harness starts and stops processes, sets a start barrier and verifies outputs. **It does not coordinate the phases or tell a validator when to vote.**
- Adversarial and liveness scenarios: 4/4, 3/4, 2/4, forged signature, modified network/round, replay and corrupted signing journal.

## Locally exercised commands

```bash
python3 -m pip install 'cryptography>=42,<47'  # ONLY for this non-production reference model
python3 research/block2_autonomous_lab.py --selftest
```

The model was run three consecutive times before packaging and passed each time in this environment. It uses a locally available vetted Ed25519 implementation. **The Rust blockchain's existing Cargo tests do not execute this Python laboratory**, and the current ZIP Installer does not install Python dependencies or run this laboratory. The Rust project is intentionally unchanged, so its previously accepted CI baseline remains intact.

## Critical architectural limitations

1. The Python reference wire format **is not the native SpiderBFT Phase-2 Rust wire protocol**. It is a behavior model intended to be ported and tested against real Rust signatures / serialization before any integration.
2. Keys are deterministic and publicly known. No production key custody, discovery, peer authentication, DoS controls or public network access.
3. This lab covers only one candidate at height 1, round 0. No timeout / view-change pacemaker, cross-round locks, Byzantine leader equivocation recovery, validator set changes or full safety/liveness proof.
4. A research certificate only shows signed votes; it **MUST NOT** advance the live `Ledger`, declare a block final, or authorize real SPD / USDT activity.
5. The Python test model is not a replacement for native, independently operated Rust validators, adversarial distributed tests or independent security audits.

## Block 02 remaining acceptance gates

- Implement compatible protocol messages, authenticated peer exchange and per-validator signing in the **Rust** SpiderBFT Phase-2 code.
- Integrate automatic proposal checking, per-process prevote and precommit decisions and WAL replay with the native Rust node, without using the legacy first-height lock.
- Prove preservation of locks and commit safety through view changes / partitions and verify progress under documented assumptions.
- Run four Rust validators on independent OS processes and then separate machines; demonstrate identical committed state roots and safe restarts.
- Verify by `cargo check --all-targets`, `cargo test --all-targets`, Clippy, stress/fuzz tests and independent review. No financial mainnet until audits.

This is a substantive **prototype / acceptance-model milestone**, NOT closure of Block 02.
