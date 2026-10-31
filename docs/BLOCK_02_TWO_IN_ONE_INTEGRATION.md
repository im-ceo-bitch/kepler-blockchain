# Block 2 cumulative integration candidate — TWO-IN-ONE (31 Oct 2026)

**Research/CI candidate. Not a production-ready BFT network.** This ZIP includes
all 20 files from the previous `spider-update.zip` that were NOT uploaded by the
user, plus the new work in the present increment. Upload this ZIP **alone** to
GitHub repository root; do not upload the old patch first.

## New work on three acceptance areas

### 1. Competing proposals / leader change

- `finality_gate::view_change::JustifiedProposal`: validates a nominated leader's
  actual signed block by independent ledger execution; checks a contiguous
  signed timeout-QC chain from round zero through the previous round; validates
  any claimed valid-round prevote QC strictly earlier than proposal round and
  targeting the exact same candidate hash.
- `ProposalInbox` identifies signer equivocation at a single height/round
  (two differently hashed blocks, both with real proposer signatures).
- The research peer calls this verification before accepting a proposal. Its
  fixed candidate policy remains intentionally restrictive: this is **not** a
  complete multi-value asynchronous view-change reactor.

### 2. Connecting BFT evidence to ledger execution

- `finality_gate::certified_node::CertifiedNode` is a separate explicitly
  certified-ledger API; the only write path consumes `FinalityEvidence` and
  runs full certificate verification, block execution, and fsynced journal
  commit. Its candidate/mempool API does not publish unfinalized blocks.
- `spider-certified-node` accepts `status` or `import` with arbitrary supplied
  genesis and validator-set JSON; it **never** imports a naked block.
- The pre-existing `spider-node dev-block` remains a separate, deliberately
  unfinalized, locally scoped dev command. The public P2P process is **not**
  promoted to a production validator by this patch.

### 3. Adversarial checks and limitations

- Two competing values from the same authenticated proposer in the same round;
  view-change proof omission and tampered/quorum-deficient timeout evidence;
  wrong valid-round, forged prevote, and too-small valid-round quorum.
- Failure to import under-quorum or forged finality, no state change, replayed
  heights, verified recovery across restart, and a bounded 4-of-4 quorum
  intersection / at most 1 Byzantine static model.
- This is NOT an independently validated TLA+/Ivy/Coq model; it does NOT cover
  arbitrary Byzantine asynchronous message schedules, partitions, multi-host
  signers, peer replay DoS, validator rotation, or production key custody.

## Required GitHub Actions acceptance

```sh
cargo fmt --all -- --check  # installer runs cargo fmt --all first
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets
python3 tools/block1_core_gate.py
python3 research/block2_byzantine_overlap.py
```

Every Rust test must be run in CI on the fully staged new ZIP. Local checks
without `cargo` or `rustc` cannot prove this patch compiles. Its success does
not close full production Block 2 consensus safety/liveness acceptance.

## Explicitly outstanding

- A complete competing-value multi-round reactor with protocol-wide proposer
  justification transfer, crash-safe candidate storage and liveness recovery;
- An authenticated P2P validator network with consensus-finality enforced on
  **all** public sync/import paths and safe node lifecycle;
- Formal proof/model checking of the concrete protocol and multi-host
  adversarial integration evidence plus independent security review.

**Do not use this code to store real SPD, USDT, or customer funds.**
