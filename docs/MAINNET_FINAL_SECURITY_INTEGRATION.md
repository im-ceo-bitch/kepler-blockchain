# Final security integration — first acceptance increment

**NO-GO.** This increment does not implement a live Mainnet reactor or authorize
issuance. It builds on Block 11 plus the cumulative Blocks 12–14 patch. No
production keys, signatures, balances or genesis are created.

## 1. Cross-round BFT

The existing SecuredReactor V2 reserves NIL before a timeout and refuses timeouts
after a block vote. A split vote can therefore stall even with honest nodes.
Do not simply allow timeout signatures to unlock a value. The existing native
Phase2SafeSigner already checks matching higher-round prevote QCs, but V2 never
passes those proofs to the signer and forbids changing rounds with a lock.
The new `testnet/mainnet_cross_round_model.py` enumerates synchronous rounds at
one height, 4 equal-power members, at most one equivocating member, two values,
three rounds, arbitrary delivery of each round's prevote QC before precommit.
All genuine previous QCs are available as possible proofs; allowing more proof
availability than actual delivery is conservative for this bounded model.
A precommit requires a matching prevote. A different locked value requires a
QC whose round is strictly between the saved lock and current round. A timeout
certificate alone is never a proof for a conflicting value. It finds 543 distinct
reachable final states at round three without two decisions. This is not a
proof of asynchronous safety or liveness, and does not execute Rust or model
storage, message replay, proposer authentication or network partitions.

Native work remaining (review together rather than cherry-picking rules):
- Specify a new rehearsal signature domain and signed proposal envelope binding
  the valid-round QC, value and round. Preserve the V2 domain and journals.
- Replace the V2 exclusive pre-vote timeout with phase-specific round progress
  evidence. Persist the high QC and lock across round transitions. Collect NIL
  votes without authorizing an unlock; only the matching verified QC can do so.
- Route proposals through native execution before vote; pass genuine QC proofs
  into SafeSigner. Verify round-specific proposal reservation and replay rules.
- Implement a bounded automatic pacemaker with backoff; late certificates and
  round jumps must be handled without accepting conflicting finalized values.
- Run native independent-process fault tests (1 missing node, split vote,
  Byzantine equivocation, 2+2 partition and healing, stale QC, restart during
  durable writes). Do not call the finite model a successful native test.

## 2. TLS rehearsal evidence channel

`testnet/mainnet_peer_tls.py` implements an actual TLS 1.3 one-request relay.
`serve_once` accepts a connected socket, verifies a private CA chain and exact
allowlisted client certificate SHA-256; `request_evidence` verifies CA, server
name and exact server certificate SHA-256. Both require a dedicated ALPN.
Frames use the existing M01R header and a 2 MiB bound; absolute deadlines are
checked across reads and writes. Only an exact `evidence` request is forwarded
to an explicitly configured loopback backend. Vote/timeout/finalize requests
are rejected. The response shape/height is checked, but it is untrusted until
native certificate and state replay against a trusted checkpoint succeed.
TLS certificates do not replace BFT signing keys or prove ledger truth.

This is a callable lab component, not a deployed service, autonomous daemon or
production key-management implementation. The test suite uses disposable
certificates and an actual TLS socket with a simulated Rust backend; no real
Rust node is exercised. The caller must isolate the local backend from other
processes, cap concurrent connections, securely configure pins, use separate
transport and consensus keys, and plan certificate expiration/revocation and
rotation. No public listener is opened by importing the module. A full voting
transport requires authorization by peer identity and the new consensus state
machine; do not enable it by expanding the request allowlist.

## 3. Economic proposal (not approved)

`MAINNET_SECURITY_POLICY.proposal.json` is a separate non-executable proposal.
It subdivides the existing community allocation: 4 million SPD in initial
validator bonds, 6 million SPD in a controlled unlocked community account.
No public sale or founder/team unlock; 1 million SPD bond per validator; proposed
60-day unbonding and 30-day evidence window, 5% per proven same-slot equivocation
transferred to security allocation, zero offline slash; proposed Treasury 3/5.
These are design assumptions, not security guarantees or market valuations.
The current Rust draft uses block-count delays; days must not be translated
without an approved time rule. Funding must be committed as explicit locked
state in a future production genesis; existing role-based rehearsal vesting
cannot execute this proposal. Remaining vesting schedules, repeated-offence
rules, validator removal, reward eligibility and custody keys remain unresolved.
The original M-01 cap, 75/25 issuance, allocation percentages, rewards and 90/10
fees are unchanged. Original release decisions remain unapproved.

## Reproduce

```
python3 -m unittest discover -s testnet/tests -p 'test_mainnet_peer_tls.py' -v
python3 -m unittest discover -s testnet/tests -p 'test_mainnet_cross_round_model.py' -v
python3 -m unittest discover -s testnet/tests -p 'test_mainnet_security_proposal.py' -v
python3 -m unittest discover -s testnet/tests -p 'test*.py'
python3 -m unittest discover -s gateway/tests -p 'test*.py'
python3 -m unittest discover -s research/tests -p 'test*.py'
python3 tools/block1_release_gate.py
```
TLS tests require Python with OpenSSL TLS 1.3 and the `openssl` executable.
No Rust or Root source changes in this increment; native build not run here.
