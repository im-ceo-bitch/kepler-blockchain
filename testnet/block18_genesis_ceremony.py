#!/usr/bin/env python3
"""Offline signed-funded M-01 ceremony. No key generation, startup or activation.
Use a trusted isolated operator host. Obtain all SHA-256 pins independently.
The pinned native executable is trusted local code, not sandboxed code.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from mainnet_preflight import BINARY_CAP, JSON_CAP, HEX, digest, parse, pin_digest, read_regular
from private_spd import verify, shape, public_key, integer, HEX_SIG
from monetary_replay_oracle import addr
from local_testnet import encode_str, u64
from monetary_engine import YEAR_MS
from release_policy import audit_policy
import monetary_policy as m

FIELDS = ('policy', 'community_unlock_atomic', 'bond_per_validator_atomic', 'terms')
STATUS = 'OFFLINE_SIGNED_FUNDED_GENESIS_REVIEW_ONLY'
PIN_NAMES = ('binary', 'policy', 'candidate', 'proofs', 'funding')


def terms_review(candidate, funding):
    shape(funding, FIELDS)
    policy, terms = funding['policy'], funding['terms']
    shape(policy, ('minimum_bond', 'unbond_blocks', 'slash_bps', 'treasury_threshold', 'treasury_signers'))
    shape(terms, ('unbond_ms', 'evidence_ms', 'treasury_recovery_ms', 'liquidity_key'))
    unlock = integer(funding['community_unlock_atomic'], 'unlock')
    bond = integer(funding['bond_per_validator_atomic'], 'bond')
    if not 4 * bond <= unlock <= m.AMOUNTS[0] or not integer(policy['minimum_bond'], 'minimum') <= bond:
        raise ValueError('invalid community funding or bond')
    integer(policy['unbond_blocks'], 'legacy unbond blocks')
    if not 1 <= integer(policy['slash_bps'], 'slash') <= 10000:
        raise ValueError('invalid slash bps')
    if not 0 < integer(terms['evidence_ms'], 'evidence') < integer(terms['unbond_ms'], 'unbond') <= YEAR_MS:
        raise ValueError('invalid elapsed time window')
    if not integer(terms['treasury_recovery_ms'], 'recovery') <= YEAR_MS:
        raise ValueError('invalid treasury recovery time')
    signers = policy['treasury_signers']
    if not isinstance(signers, list) or not 2 <= integer(policy['treasury_threshold'], 'threshold') <= len(signers) <= 16:
        raise ValueError('invalid treasury quorum')
    raw = terms['liquidity_key']
    if not isinstance(raw, list) or len(raw) != 32 or any(type(n) is not int or not 0 <= n <= 255 for n in raw):
        raise ValueError('invalid liquidity public key')
    liquidity = public_key(bytes(raw).hex())
    spec = candidate['spec']
    roles = [e['public_key'] for e in spec['allocations']]
    validators = spec['validator_public_keys']
    required = roles + validators + signers + [liquidity]
    for key in required:
        public_key(key)
    if len(set(required)) != len(required) or spec['owner_public_key'] in required:
        raise ValueError('administrative, custody, validator and approval keys must be distinct')
    # Exact independent height-zero accounting. Keys, not addresses, are used to
    # identify the allocation; each view is separately checked against addr(key).
    accounts = {k: (n, n, 0, 0) for k, n in zip(roles, m.AMOUNTS)}
    accounts[roles[0]] = (m.AMOUNTS[0] - unlock, m.AMOUNTS[0] - unlock, 0, 0)
    accounts.update({k: (bond, 0, bond, 0) for k in validators})
    accounts[liquidity] = (unlock - 4 * bond, 0, 0, unlock - 4 * bond)
    if sum(v[0] for v in accounts.values()) != m.GENESIS_SUPPLY:
        raise ValueError('genesis conservation failure')
    return sorted(required), accounts


def validate_pin(pin):
    shape(pin, ('chain_id', 'genesis_hash', 'height', 'tip', 'state_root'))
    if (type(pin['height']) is not int or pin['height'] != 0 or pin['tip'] != pin['genesis_hash']
            or not isinstance(pin['chain_id'], str) or not pin['chain_id'].startswith(m.MAINNET_PREFIX)
            or not HEX.fullmatch(pin['chain_id'][len(m.MAINNET_PREFIX):])
            or any(not isinstance(pin[k], str) or not HEX.fullmatch(pin[k]) for k in ('genesis_hash', 'tip', 'state_root'))):
        raise ValueError('not an exact M-01 height-zero checkpoint')
    return pin


def signing_message(pin):
    return b'SPIDER/M01/SIGNED-TIMED-GENESIS/V1\0' + b''.join(encode_str(pin[k]) for k in ('chain_id','genesis_hash','tip','state_root')) + u64(0)


def approvals_review(approvals, required, message):
    if not isinstance(approvals, list) or len(approvals) != len(required):
        raise ValueError('all funding authorities must sign')
    seen = set()
    for approval in approvals:
        shape(approval, ('signer', 'signature'))
        key, sig = approval['signer'], approval['signature']
        if key not in required or key in seen or not isinstance(sig, str) or not HEX_SIG.fullmatch(sig):
            raise ValueError('invalid, unknown or duplicate funding approval')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(sig), message)
        except InvalidSignature as exc:
            raise ValueError('invalid funding signature') from exc
        seen.add(key)


def native(args):
    p = subprocess.run([str(x) for x in args], capture_output=True, timeout=60, check=False)
    lines = p.stdout.splitlines()
    if p.returncode or len(lines) != 2 or not lines[0].startswith(b'OFFLINE_CANDIDATE_VERIFIED '):
        raise ValueError('native verifier rejected candidate')
    return parse(lines[1])


def verify_view(view, pin, key, expected, timestamp):
    fields = ('balance_atomic','vesting_locked_atomic','bonded_atomic','model_available_atomic')
    exact = dict(schema=1, status='OFFLINE_SIGNED_FUNDED_REHEARSAL_ONLY', asset='SPD', decimals=9,
                 checkpoint=pin, address=addr(key), timestamp_ms=str(timestamp), nonce='0',
                 issued_atomic=str(m.GENESIS_SUPPLY), unpaid_reward_pool_atomic='0', max_supply_atomic=str(m.MAX_SUPPLY),
                 live_issuance_authorized=False, transfer_enabled=False, live_balance_available=False)
    exact.update(zip(fields, map(str, expected)))
    if json.dumps(view, sort_keys=True) != json.dumps(exact, sort_keys=True):
        raise ValueError('native height-zero account differs from independent accounting')


def ceremony(paths, pins, *, trusted_max_ms, checkpoint_path=None, checkpoint_sha256=None):
    shape(paths, PIN_NAMES); shape(pins, PIN_NAMES)
    raw = {k: read_regular(paths[k], BINARY_CAP if k == 'binary' else JSON_CAP) for k in PIN_NAMES}
    for k in PIN_NAMES:
        pin_digest(raw[k], pins[k])
    policy, candidate, proofs, funding = (parse(raw[k]) for k in PIN_NAMES[1:])
    audit_policy(policy)
    if candidate.get('status') != m.STATUS:
        raise ValueError('M-01 candidate required')
    verify(candidate, proofs)
    timestamp = candidate['spec']['timestamp_ms']
    if type(trusted_max_ms) is not int or not timestamp <= trusted_max_ms <= 2**64-1:
        raise ValueError('invalid trusted timestamp bound')
    reviewing = checkpoint_path is not None
    shape(funding, (*FIELDS, 'approvals') if reviewing else FIELDS)
    draft = {k: funding[k] for k in FIELDS}
    required, accounts = terms_review(candidate, draft)
    pin = None
    if reviewing:
        pin_raw = read_regular(checkpoint_path, JSON_CAP)
        pin_digest(pin_raw, checkpoint_sha256)
        pin = validate_pin(parse(pin_raw))
        approvals_review(funding['approvals'], required, signing_message(pin))
    with tempfile.TemporaryDirectory(prefix='spyder-block18-') as tmp:
        base = Path(tmp)
        for k, data in raw.items():
            (base/k).write_bytes(data)
            (base/k).chmod(0o700 if k == 'binary' else 0o600)
        (base/'draft').write_text(json.dumps(draft))
        prefix = [base/'binary',base/'candidate',base/'proofs']
        preview = native(prefix + ['--preview-signed-funding',base/'draft'])
        shape(preview, ('status','checkpoint','signing_message_hex','live_issuance_authorized'))
        derived = validate_pin(preview['checkpoint'])
        if (preview['status'] != 'OFFLINE_SIGNING_PREVIEW_ONLY' or preview['live_issuance_authorized'] is not False
                or preview['signing_message_hex'] != signing_message(derived).hex()):
            raise ValueError('invalid native preview')
        if not reviewing:
            return dict(status='OFFLINE_SIGNING_PREVIEW_ONLY', checkpoint=derived,
                        signing_message_hex=preview['signing_message_hex'], required_signers=required,
                        input_sha256=pins, live_issuance_authorized=False, production_genesis_created=False)
        if derived != pin:
            raise ValueError('funding terms do not reproduce independently pinned checkpoint')
        (base/'pin').write_bytes(pin_raw)
        (base/'history').write_bytes(b'[]')
        for key, expected in accounts.items():
            view = native(prefix + ['--signed-funded-wallet-view',base/'funding',base/'history',str(trusted_max_ms),base/'pin',addr(key)])
            verify_view(view, pin, key, expected, timestamp)
    return dict(status=STATUS, checkpoint=pin, checkpoint_sha256=checkpoint_sha256,
                input_sha256=pins, verified_account_count=len(accounts), required_signer_count=len(required),
                genesis_supply_atomic=str(m.GENESIS_SUPPLY), validator_reserve_atomic=str(m.VALIDATOR_RESERVE),
                bonded_atomic=str(4 * draft['bond_per_validator_atomic']),
                liquidity_atomic=str(draft['community_unlock_atomic'] - 4 * draft['bond_per_validator_atomic']),
                locked_vesting_atomic=str(m.GENESIS_SUPPLY - draft['community_unlock_atomic']),
                production_genesis_created=False, live_issuance_authorized=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=['preview', 'review'])
    for k in PIN_NAMES:
        p.add_argument('--'+k, type=Path, required=True)
        p.add_argument('--'+k+'-sha256', required=True)
    p.add_argument('--trusted-max-ms', type=int, required=True)
    p.add_argument('--checkpoint', type=Path)
    p.add_argument('--checkpoint-sha256')
    a = p.parse_args()
    if (a.mode == 'review' and (a.checkpoint is None or a.checkpoint_sha256 is None)) or (a.mode == 'preview' and (a.checkpoint is not None or a.checkpoint_sha256 is not None)):
        p.error('review requires both checkpoint and independent SHA-256; preview accepts neither')
    try:
        result = ceremony({k:getattr(a,k) for k in PIN_NAMES}, {k:getattr(a,k+'_sha256') for k in PIN_NAMES},
                          trusted_max_ms=a.trusted_max_ms, checkpoint_path=a.checkpoint, checkpoint_sha256=a.checkpoint_sha256)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as exc:
        p.exit(1, f'REJECTED: {type(exc).__name__}: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
