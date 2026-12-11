# Block 12 — consolidated consensus rehearsal update

**Status: not production, not release authorization, Block 12 acceptance pending.**
Base: Block 11 baseline hotfix as reported installed by owner. This ZIP includes
all Block 12.1 files as well as the round/recovery follow-up. No previous Block 12
ZIP is required. Do not install on top of unrelated divergent consensus edits.

## Implemented in this candidate

- M-01 candidate execution, signed prevote/precommit collection and durable
  finality, using the same approved monetary policy and draft security parameters.
- Conservative timeout-before-block-vote: reserve a NIL prevote durably before
  signing a timeout. A local signer that has already voted for a block cannot
  sign that round's timeout. A timeout is never an unlock authorization.
- Up to eight consecutive higher rounds; verify the full signed timeout sequence
  before voting or finalizing. Select the next proposer with the existing
  deterministic proposer schedule. Persist verified round proof and candidate;
  check the signer watermark and saved locks on restart. No same-height lock
  transfer is permitted by this adapter. The proposal guard remains per-height.
- Timeout collection verifies signatures, network, height and round, and ignores
  duplicate deliveries. Require strictly greater than two-thirds voting power.
- Local TCP certificate retrieval and bounded catch-up: at most 32 blocks and
  8 MiB per request batch. Independently execute every block and match an externally
  trusted target checkpoint before publishing any records. Individual journal
  records remain bounded. A subsequent disk/capacity failure can leave a committed
  prefix; reopen only with an independently verified exact prefix checkpoint.
- The earlier loopback TCP limits remain unchanged. Remote responses are not
  independent trust anchors and the transport is not caller-authenticated.

## Safety argument and limits

For four equal-power validators, any two three-member quorums share at least two
members. With at most one Byzantine member, at least one shared member is honest.
If honest members durably reserve NIL before issuing timeout and never sign a
block prevote for the same slot, a timeout quorum cannot coexist with a block
prevote quorum for that slot. This is a narrow argument for the missing-leader
case, not a complete BFT proof. Dedicated keys and durable exclusive signer
ownership are required; another signing API or loss/rollback of signer storage
can violate the assumption. Timeout certificates do not carry separate NIL QCs.

The model intentionally stalls if two honest validators have already voted for
blocks and remaining validators cannot form a timeout quorum. It cannot resolve
all split-vote situations, transfer valid-round locks or implement a complete
pacemaker. The per-height proposal reservation can also prevent a returning
leader from proposing a different block. There is no automatic timer, authenticated
multi-host transport, autonomous Mainnet daemon, or dynamic validator-set change.
The secured rehearsal domain is changed to V2 (PREVOTE-TIMEOUT) so V1 rehearsal
certificates and keys/journals must not be reused across the protocol boundary.
Start with a new disposable namespace and fresh dedicated test keys. This is
not a change to the approved SPD issuance policy or the Devnet genesis.

## Tests and acceptance

- Existing Rust two-height round-zero tests remain. Added Rust scenario for four
  reactors: delayed leader, three timeout signatures, malformed/duplicate
  timeout evidence, restart before/after round advance, stale proposal refusal,
  refusal to timeout after block prevote, round-one finalization, precommit
  restart, wrong checkpoint refusal, and TCP catch-up of the lagging reactor.
  These are source-level tests, not an executed native acceptance result.
- Independent Python finite quorum model enumerates faulty member assignments,
  intersecting quorums, exclusive timeout/block votes, 2+2 partitions, and the
  documented stalled split-vote case. It does not execute the Rust implementation.
- Locally executed: testnet 97/97, gateway 15/15, research 6/6; baseline 50 hashes
  preserved. Rust toolchain unavailable in the current environment.

Install via existing staging ZIP workflow: it formats, compiles, runs all Rust
tests, and lints before copying verified sources into main. No installer check is
removed or weakened. Do not declare Block 12 complete until native verification,
complete cross-round safety/liveness design, autonomous multi-process and
partition recovery, authenticated transport and production policy approval pass.
Root Engine must be synchronized from the formatted CI-verified Blockchain
snapshot, not from this unformatted patch. Activation guards, legacy Devnet,
M-01 maximum supply, genesis allocations, fee policy and reward budget unchanged.
