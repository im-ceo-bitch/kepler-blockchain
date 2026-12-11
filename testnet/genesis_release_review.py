#!/usr/bin/env python3
"""Read-only height-zero review of a signed M-01 candidate; never activate funds.
All pins must be independently reviewed. Run only on a trusted offline host.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from mainnet_preflight import (JSON_CAP, BINARY_CAP, read_regular, parse, pin_digest,
                               digest, preflight)
from private_spd import verify
from monetary_replay_oracle import checkpoint, addr
import monetary_policy as p
from release_policy import audit_policy
from monetary_engine import snapshot


def review(binary, policy_path, candidate_path, proofs_path, checkpoint_path, *,
           binary_sha256, policy_sha256, candidate_sha256, checkpoint_sha256, trusted_max_ms):
    paths = (binary, policy_path, candidate_path, proofs_path, checkpoint_path)
    raw = [read_regular(path, cap) for path, cap in zip(paths, (BINARY_CAP, JSON_CAP, JSON_CAP, JSON_CAP, JSON_CAP))]
    for i, pin in ((0,binary_sha256),(1,policy_sha256),(2,candidate_sha256),(4,checkpoint_sha256)):
        pin_digest(raw[i], pin)
    policy, candidate, proofs, pin = map(parse, raw[1:])
    audit_policy(policy)
    if not isinstance(candidate, dict) or candidate.get('status') != p.STATUS:
        raise ValueError('only signed M-01 candidates accepted')
    verify(candidate, proofs)
    spec = candidate['spec']
    if spec['owner_public_key'] in {e['public_key'] for e in spec['allocations']}:
        raise ValueError('release review requires separate administrative and custody keys')
    if type(pin.get('height')) is not int or pin != checkpoint(candidate, []):
        raise ValueError('expected exact height-zero rehearsal commitment')
    if type(trusted_max_ms) is not int or not spec['timestamp_ms'] <= trusted_max_ms <= 2**64-1:
        raise ValueError('invalid trusted timestamp bound')
    # Copy checked bytes, not paths controlled by other processes. Existing native
    # preflight repeats verification, including the actual Rust implementation.
    with tempfile.TemporaryDirectory(prefix='spyder-genesis-review-') as folder:
        base = Path(folder)
        copies = [base/name for name in ('verifier','policy.json','candidate.json','proofs.json','checkpoint.json')]
        for path, data in zip(copies,raw):
            path.write_bytes(data)
            path.chmod(0o600)
        empty = base/'empty.json'
        empty.write_bytes(b'[]')
        native = preflight(copies[0],copies[2],copies[3],empty,copies[4],
                           binary_sha256=binary_sha256, checkpoint_sha256=checkpoint_sha256,
                           trusted_max_ms=trusted_max_ms)
    if (native['candidate_sha256'] != candidate_sha256 or native['proofs_sha256'] != digest(raw[3])
            or native['checkpoint'] != pin or native['issued_atomic'] != str(p.GENESIS_SUPPLY)
            or native['reward_pool_atomic'] != '0' or native['live_issuance_authorized'] is not False):
        raise ValueError('native genesis report mismatch')
    s = snapshot(0)
    return dict(schema=1, status='SIGNED_GENESIS_REHEARSAL_REVIEWED', live_issuance_authorized=False,
                policy='M-01', policy_sha256=policy_sha256, candidate_sha256=candidate_sha256,
                proofs_sha256=digest(raw[3]), verifier_sha256=binary_sha256,
                checkpoint_sha256=checkpoint_sha256, rehearsal_checkpoint=pin,
                legacy_candidate_chain_id=candidate['genesis']['chain_id'],
                legacy_candidate_genesis_hash=candidate['genesis_hash'],
                timestamp_ms=str(spec['timestamp_ms']), trusted_max_ms=str(trusted_max_ms),
                required_signer_count=len(candidate['required_signers']),
                owner_public_key=spec['owner_public_key'],
                validator_public_keys=sorted(spec['validator_public_keys']),
                allocation_review=[dict(role=role, public_key=entry['public_key'], address=addr(entry['public_key']),
                                        amount_atomic=str(amount), rehearsal_locked_atomic=str(locked))
                                   for role,entry,amount,locked in zip(p.ROLES,spec['allocations'],p.AMOUNTS,s['locked'])],
                maximum_atomic=str(p.MAX_SUPPLY), genesis_atomic=str(p.GENESIS_SUPPLY),
                reserved_atomic=str(p.VALIDATOR_RESERVE), rehearsal_unlocked_atomic=str(s['genesis_unlocked']),
                production_liquidity_approved=False, production_genesis_created=False,
                blockers=policy['pending'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary','policy','candidate','proofs','checkpoint'):
        parser.add_argument('--'+name, required=True, type=Path)
    for name in ('binary','policy','candidate','checkpoint'):
        parser.add_argument('--'+name+'-sha256', required=True)
    parser.add_argument('--trusted-max-ms', required=True, type=int)
    a = parser.parse_args()
    try:
        result = review(a.binary,a.policy,a.candidate,a.proofs,a.checkpoint,
                        binary_sha256=a.binary_sha256, policy_sha256=a.policy_sha256,
                        candidate_sha256=a.candidate_sha256, checkpoint_sha256=a.checkpoint_sha256,
                        trusted_max_ms=a.trusted_max_ms)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError,subprocess.SubprocessError) as exc:
        parser.exit(1, f'BLOCKED: {type(exc).__name__}: genesis review failed\n')
    print(json.dumps(result,sort_keys=True))


if __name__ == '__main__':
    main()
