# Block 13 — Root & Wallet preparation

Status: OFFLINE REHEARSAL / DEVNET ONLY. No production funds or node activation.

## Capability discovery

Authenticated `GET /v1/network-capabilities` uses the existing Wallet Gateway
Bearer token, rate limiter and no-store response. It is a local capability
contract, not an upstream call or proof of node health. The current served
chain is always `spider-devnet-1`; `mainnet.chain_id` is null and all Mainnet
live balance, transfer and issuance flags are false. No new write routes.
Wallet clients must keep a separately provisioned network/genesis pin and must
not enable transfers or show a Mainnet balance based on discovery alone.
Older gateways may return 404; clients must treat that as unavailable, not
fall back to Devnet as if it were Mainnet.

## Native offline account view

Build the existing `spider-issuance-check` binary from reviewed source. Supply
only disposable test keys/records and a trusted, independently obtained
checkpoint from the **secured V2** domain (Block 12), not the old unsecured
replay. The draft security policy is explicit; no defaults are selected.

```
spider-issuance-check candidate.json proofs.json --secured-wallet-view \
    draft-policy.json secured-evidence.json TRUSTED_MAX_MS trusted-checkpoint.json ADDRESS
```

The command verifies possession proofs, reconstructs the secured genesis,
re-executes each certificate and sidecar, checks the exact independent pin,
and returns JSON with balance, vesting lock, bonded amount, model-available
amount, nonce, issued amount (including unpaid rewards), and reserve accounting.
All atomic amounts and nonce/timestamp are decimal strings; height is bounded
by 1024. Each input is limited to 2 MiB. Output is rehearsal only. The caller
must check successful process exit AND the final JSON line (the earlier
candidate-verification line is not a successful history check). An invalid
address, wrong history, checkpoint, scope, time or lock invariant fails closed.
The CLI does not write journal files, sign, broadcast, access private keys or
run a network service. Treasury model-available amount does not bypass multisig.
The independent pin, binary provenance and time bound are external operator
responsibilities; a checkpoint obtained from the same untrusted source as the
history cannot detect a rollback. Never use this CLI report as a production
balance proof.

## Acceptance and blockers

New Rust unit tests cover genesis founder lock, zero-balance address, wrong
state root, truncated history, invalid bound and invalid address. These tests
are not locally executed. Python gateway tests exercise the actual loopback
HTTP route, token refusal, query and write rejection and no upstream proxying.
The Root client uses a backward-compatible, blocked-only readiness extension.
Block 12 remains a conservative local V2 rehearsal; the autonomous authenticated
multi-host consensus, cross-round liveness, policy approval, live Wallet API,
Root network controller and independent release audit remain mandatory.
No monetary-policy or legacy Devnet genesis changes.
