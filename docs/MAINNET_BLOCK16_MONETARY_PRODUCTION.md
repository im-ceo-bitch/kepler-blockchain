# Block 16 — Monetary Production: funded genesis candidate

Status: implementation candidate, offline rehearsal only. No Mainnet activation.

## Changes

`SecuredReplay::new_funded_rehearsal` accepts explicit `GenesisFunding` atomic
amounts. It creates a separate domain from the existing secured V2 rehearsal.
The funding parameters are committed to the derived chain ID; the funded money
state is committed to the new genesis hash. The height-zero security state also
commits to the four initial bonds. Existing unfunded constructors and V1 monetary
state-root preimages retain their previous behavior.

The community role provides all four equal initial validator balances; the bonds
are locked in the security state at height zero. The initial unlock is deducted
from the community's vesting principal, not from total issuance. The balance of
that unlock stays in the community custody account. A dedicated liquidity
custody account and its separate authorization policy are not implemented here.

The proposal in `MAINNET_SECURITY_POLICY.proposal.json` remains UNAPPROVED. For
illustration it supplies 10,000,000 SPD of initial community unlock, including
4,000,000 SPD in bonds (1,000,000 per validator) and 6,000,000 SPD remaining in
community custody. These are test inputs only, not hard-coded production defaults.
The funded path rejects zero bonds, insufficient or excessive community unlock,
overflow, repeated genesis funding, and bonds below the explicit minimum.
The maximum supply and 15-year reward budget remain M-01.

## Native tests added

- `funded_genesis_preserves_supply_and_vesting_principal`: atomic invalid-input
  rollback, exact supply, reduced vesting principal, founder vesting unchanged,
  repeat funding rejection and all 15 annual budgets plus year 16.
- `block16_funded_genesis_bonds_and_certified_transfers`: independent genesis
  domains, deterministic checkpoints, minimum bond, rejecting spending of initial
  bonds and founder's locked allocation, executing a valid signed certificate,
  rejecting the certificate in a different funding domain and replay rejection.

The separate Python arithmetic oracle exercises the proposal, remaining principal,
invalid input and atomic remainder cases. It does not execute the Rust engine.

## Required before actual production

The new constructor trusts independently verified manifest bytes; it does not
verify signatures authorizing the funding terms. Do not expose it as a CLI/RPC
activation command. Need explicit approval and signed custody/funding terms,
production keys, an approved vesting calendar and fee rule, elapsed-time
unbonding/evidence window and validator removal/rotation. Existing draft staking
uses block heights and existing draft payouts use eligibility at annual boundaries,
not measured validator participation. Need Treasury key recovery and rotation,
production reward/fee eligibility, V3 consensus integration, native builds,
network/partition/recovery tests and independent review. The existing V2
consensus, Devnet, issuance guard, policy JSON and activation flags are unchanged.

Do not interpret successful installation of the main Cargo package as successful
compilation of the separate Block 15 `research/native_mtls` package.

## Consolidated Block 16 revision — signed timed candidate

**Status: source-level implementation, not a production activation.** The earlier
funded rehearsal is preserved unchanged. The new `preview_signed_funding` and
`new_signed_funding` paths form a separate domain with exact time and custody
parameters. The preview returns only the checkpoint and signing bytes. The signed
constructor requires independent authorization by all six allocation owners,
all four validators, every initial Treasury approval key and the separate
liquidity custody key. The independently verified upstream issuance manifest is
still a required trust input. The commitment binds the initial funding, M-01
state, validator set, Treasury policy, time rules and liquidity key. It is not
an RPC or CLI activation interface.

### Monetary transition rules in the new candidate

- Genesis funding is debited from the community allocation. All four equal
  bonds are locked; the unlocked remainder moves to a separate signed liquidity
  custody address. The community vesting principal is reduced only once.
- The 15-year cumulative budgets and maximum supply remain exactly M-01.
  Every finalized interval must have positive duration of at most 60 seconds.
  Except for height one (no previous votes), the next block commits a valid
  signed precommit quorum for its exact predecessor. Eligible bonded validators
  represented in that receipt accrue the interval duration. Annual payout per
  validator is `floor(annual_budget * eligible_certified_ms / (4 * YEAR_MS))`.
  Unpaid shares and atomic remainders remain segregated, not redistributed,
  minted again, or burned. Crossing an annual boundary splits the interval;
  accrual ends after year 15. This is a proposed receipt-based allocation rule,
  not proof of continuous uptime: a proposer could omit a fourth valid vote.
- Unbond delay and evidence window are explicit milliseconds of finalized block
  time. The evidence window is shorter than the unbond period. Old offence
  proofs are rejected; valid distinct proofs deduct from the locked bond and
  credit the security role. The static validator set **cannot release an active
  member's collateral**: a finalized membership exit protocol is necessary.
- Treasury recovery/rotation is authorized by the current Treasury quorum and
  proof of possession of every proposed replacement approval key and the new
  custody key. The exact plan is bound to height, nonce, current custody, policy
  domain and replacement keys. During the signed recovery delay, outgoing
  Treasury transfers and deposits to the reserved replacement address are
  blocked. Once due, the balance and vesting obligation move atomically to the
  unused address, and approval keys rotate. The retired account nonce is kept.
  The old quorum alone can authorize recovery; this is an explicit candidate
  power, not an approved governance policy. Loss of quorum is not recoverable
  through this mechanism; there is no unilateral administrator bypass or veto.
- Default serialized legacy sidecars omit the new optional fields, preserving
  the old canonical commitment bytes. Old domains cannot use the new commands.
- Existing 90/10 fees (atomic remainder to validators, equal division among the
  fixed four) and draft vesting schedule are unchanged. Separate liquidity is
  single-key custody in this candidate, not automatically Treasury multisig.

### Acceptance and unresolved dependencies

Run the existing installer and strict native gate; additionally execute the
Block 15 native TLS acceptance for its separate package. New Rust tests cover
signed genesis, forged/missing/duplicate approvals, separate liquidity, receipt
verification, recovery delay and rotation, old approval rejection, unbonding,
evidence expiration, annual split and exact reward accounting. These native tests
were authored but not executed in the archive preparation environment.

The 60-day unbond, 30-day evidence, 5% penalty, 3-of-5 approval and 10M SPD
funding values from the security proposal remain **unapproved**. Tests use
short synthetic periods; no default is a production authorization. Explicit
review of reward receipt fairness, fee eligibility, recovery authority, custody,
vesting and authenticated consensus time is still required. The existing BFT
static membership, bounded rehearsal journal (1024 records), and per-height
recent timestamp map are not a production storage/membership system. The signed
funded candidate is not wired to the live V3 node, gateway or Root. No funds
were created in a live chain. No activation guard was removed.
